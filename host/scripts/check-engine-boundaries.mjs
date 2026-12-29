import { readdirSync, readFileSync } from 'node:fs';
import { dirname, resolve, relative } from 'node:path';
import { fileURLToPath } from 'node:url';
import ts from 'typescript';

const hostRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const sourceRoot = resolve(hostRoot, 'src');
const engineRoot = resolve(sourceRoot, 'engine');
const directoryRoot = resolve(engineRoot, 'directory');
const helperNames = new Set(['DirectoryDomain.ts', 'DirectoryObjects.ts', 'DirectoryQuery.ts', 'DirectoryGroups.ts', 'DirectoryGpo.ts', 'DirectoryResult.ts', 'DirectoryReplication.ts']);
const serviceNames = new Set(['DirectoryCore.ts', 'DirectoryDnsRegistrationService.ts', 'DirectoryMachineTrustService.ts', 'DirectoryForestService.ts', 'DirectoryGpoService.ts', 'DirectorySecurityService.ts', 'DirectoryObjectCrudService.ts']);
const files = [];
function collect(dir) {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const path = resolve(dir, entry.name);
    if (entry.isDirectory()) collect(path);
    else if (entry.isFile() && /\.tsx?$/.test(entry.name) && !entry.name.endsWith('.test.ts')) files.push(path);
  }
}
collect(engineRoot);

const errors = [];
const dependencies = new Map();
function inside(path, root) { return path === root || path.startsWith(root + '/'); }
function display(path) { return relative(hostRoot, path); }
for (const file of files) {
  const source = ts.createSourceFile(file, readFileSync(file, 'utf8'), ts.ScriptTarget.Latest, true);
  const imports = [];
  for (const node of source.statements) {
    if ((ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) && node.moduleSpecifier && ts.isStringLiteral(node.moduleSpecifier)) {
      imports.push({ specifier: node.moduleSpecifier.text, line: source.getLineAndCharacterOfPosition(node.getStart()).line + 1,
        typeOnly: node.isTypeOnly || (ts.isImportDeclaration(node) && node.importClause?.isTypeOnly) });
    }
  }
  for (const { specifier, line, typeOnly } of imports) {
    const location = `${display(file)}:${line}`;
    if (specifier === 'react' || specifier.startsWith('react/') || specifier === 'react-dom' || specifier.startsWith('react-dom/')) {
      errors.push(`${location}: engine imports ${specifier}`);
    }
    if (!specifier.startsWith('.')) continue;
    const target = resolve(dirname(file), specifier);
    if (inside(target, resolve(sourceRoot, 'components')) || inside(target, resolve(sourceRoot, 'App')) || inside(target, resolve(sourceRoot, 'runtime', 'WinLabRuntimeAdapter'))) {
      errors.push(`${location}: engine imports UI/runtime adapter ${specifier}`);
    }
    const baseName = file.split('/').at(-1);
    if (helperNames.has(baseName) && (inside(target, resolve(directoryRoot, 'DirectoryEngine')) || inside(target, resolve(sourceRoot, 'storage')))) {
      errors.push(`${location}: directory helper imports engine entry or storage ${specifier}`);
    }
    if (serviceNames.has(baseName) && inside(target, resolve(directoryRoot, 'DirectoryEngine'))) {
      errors.push(`${location}: directory service imports DirectoryEngine entry ${specifier}`);
    }
    if (!typeOnly && inside(file, directoryRoot) && inside(target, directoryRoot)) {
      const resolved = ['.ts', '.tsx'].map(ext => target + ext).find(path => files.includes(path)) || target;
      if (files.includes(resolved)) {
        const edges = dependencies.get(file) || [];
        edges.push(resolved);
        dependencies.set(file, edges);
      }
    }
  }
}

const visiting = new Set();
const visited = new Set();
function visit(file, chain = []) {
  if (visiting.has(file)) {
    errors.push(`directory import cycle: ${[...chain, file].map(display).join(' -> ')}`);
    return;
  }
  if (visited.has(file)) return;
  visiting.add(file);
  for (const next of dependencies.get(file) || []) visit(next, [...chain, file]);
  visiting.delete(file);
  visited.add(file);
}
for (const file of files.filter(path => inside(path, directoryRoot))) visit(file);

if (errors.length) {
  console.error(errors.join('\n'));
  process.exitCode = 1;
} else {
  console.log(`Engine boundaries OK (${files.length} source files)`);
}
