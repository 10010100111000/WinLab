/**
 * Build-time Markdown -> HTML for lab lesson docs.
 * Source of truth is docs/labs/*.md; this script renders each `##` section
 * with unified (remark-parse + remark-gfm + remark-rehype +
 * rehype-highlight + rehype-stringify) and writes the frozen HTML into
 * src/labs/generated/, which presets import. Runs via prebuild/predev.
 */
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { unified } from 'unified';
import remarkParse from 'remark-parse';
import remarkGfm from 'remark-gfm';
import remarkRehype from 'remark-rehype';
import rehypeHighlight from 'rehype-highlight';
import rehypeStringify from 'rehype-stringify';

const hostDir = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const docs = [
  { source: resolve(hostDir, '../docs/labs/WinLab-Lab01.md'), out: 'lab01Doc.ts', exportName: 'LAB01_DOC_SECTIONS' },
  { source: resolve(hostDir, '../docs/labs/WinLab-Lab02.md'), out: 'lab02Doc.ts', exportName: 'LAB02_DOC_SECTIONS' },
  { source: resolve(hostDir, '../docs/labs/WinLab-Lab03.md'), out: 'lab03Doc.ts', exportName: 'LAB03_DOC_SECTIONS' },
  { source: resolve(hostDir, '../docs/labs/WinLab-Lab04.md'), out: 'lab04Doc.ts', exportName: 'LAB04_DOC_SECTIONS' },
  { source: resolve(hostDir, '../docs/labs/WinLab-Lab05.md'), out: 'lab05Doc.ts', exportName: 'LAB05_DOC_SECTIONS' },
  { source: resolve(hostDir, '../docs/labs/WinLab-Lab06.md'), out: 'lab06Doc.ts', exportName: 'LAB06_DOC_SECTIONS' },
  { source: resolve(hostDir, '../docs/labs/WinLab-Lab07.md'), out: 'lab07Doc.ts', exportName: 'LAB07_DOC_SECTIONS' },
  { source: resolve(hostDir, '../docs/labs/WinLab-Lab08.md'), out: 'lab08Doc.ts', exportName: 'LAB08_DOC_SECTIONS' },
  { source: resolve(hostDir, '../docs/labs/WinLab-Lab09.md'), out: 'lab09Doc.ts', exportName: 'LAB09_DOC_SECTIONS' },
  { source: resolve(hostDir, '../docs/labs/WinLab-Lab10.md'), out: 'lab10Doc.ts', exportName: 'LAB10_DOC_SECTIONS' },
  { source: resolve(hostDir, '../docs/labs/WinLab-Lab12.md'), out: 'lab12Doc.ts', exportName: 'LAB12_DOC_SECTIONS' },
  { source: resolve(hostDir, '../docs/labs/WinLab-Lab13.md'), out: 'lab13Doc.ts', exportName: 'LAB13_DOC_SECTIONS' },
  { source: resolve(hostDir, '../docs/labs/WinLab-Lab14.md'), out: 'lab14Doc.ts', exportName: 'LAB14_DOC_SECTIONS' },
  { source: resolve(hostDir, '../docs/labs/WinLab-Lab15.md'), out: 'lab15Doc.ts', exportName: 'LAB15_DOC_SECTIONS' },
  { source: resolve(hostDir, '../docs/labs/WinLab-Lab16.md'), out: 'lab16Doc.ts', exportName: 'LAB16_DOC_SECTIONS' },
  { source: resolve(hostDir, '../docs/labs/WinLab-Lab17.md'), out: 'lab17Doc.ts', exportName: 'LAB17_DOC_SECTIONS' },
  { source: resolve(hostDir, '../docs/labs/WinLab-Lab18.md'), out: 'lab18Doc.ts', exportName: 'LAB18_DOC_SECTIONS' },
  { source: resolve(hostDir, '../docs/labs/WinLab-Lab19.md'), out: 'lab19Doc.ts', exportName: 'LAB19_DOC_SECTIONS' },
  { source: resolve(hostDir, '../docs/labs/WinLab-Lab20.md'), out: 'lab20Doc.ts', exportName: 'LAB20_DOC_SECTIONS' },
  { source: resolve(hostDir, '../docs/labs/WinLab-Lab21.md'), out: 'lab21Doc.ts', exportName: 'LAB21_DOC_SECTIONS' },
  { source: resolve(hostDir, '../docs/labs/WinLab-Lab22.md'), out: 'lab22Doc.ts', exportName: 'LAB22_DOC_SECTIONS' },
  { source: resolve(hostDir, '../docs/labs/WinLab-Lab23.md'), out: 'lab23Doc.ts', exportName: 'LAB23_DOC_SECTIONS' },
  { source: resolve(hostDir, '../docs/labs/WinLab-Lab24.md'), out: 'lab24Doc.ts', exportName: 'LAB24_DOC_SECTIONS' },
  { source: resolve(hostDir, '../docs/labs/WinLab-Lab25.md'), out: 'lab25Doc.ts', exportName: 'LAB25_DOC_SECTIONS' },
  { source: resolve(hostDir, '../docs/labs/WinLab-Lab26.md'), out: 'lab26Doc.ts', exportName: 'LAB26_DOC_SECTIONS' },
  { source: resolve(hostDir, '../docs/labs/WinLab-Lab27.md'), out: 'lab27Doc.ts', exportName: 'LAB27_DOC_SECTIONS' },
  { source: resolve(hostDir, '../docs/labs/WinLab-Lab28.md'), out: 'lab28Doc.ts', exportName: 'LAB28_DOC_SECTIONS' },
  { source: resolve(hostDir, '../docs/labs/WinLab-Lab29.md'), out: 'lab29Doc.ts', exportName: 'LAB29_DOC_SECTIONS' },
  { source: resolve(hostDir, '../docs/labs/WinLab-Lab30.md'), out: 'lab30Doc.ts', exportName: 'LAB30_DOC_SECTIONS' }
];

const processor = unified()
  .use(remarkParse)
  .use(remarkGfm)
  .use(remarkRehype)
  .use(rehypeHighlight)
  .use(rehypeStringify);

function splitSections(markdown) {
  const sections = {};
  let heading = 'intro';
  let lines = [];
  const flush = () => {
    const text = lines.join('\n').trim();
    if (text) sections[heading] = text;
    lines = [];
  };
  for (const line of markdown.split('\n')) {
    const match = line.match(/^##\s+(.+)$/);
    if (match) {
      flush();
      heading = match[1].trim();
      // The developer appendix is not learner-facing content.
      if (heading.startsWith('教学实施附录') || heading.startsWith('开发者附录')) heading = '__appendix__';
      continue;
    }
    if (heading !== '__appendix__') lines.push(line);
  }
  flush();
  delete sections.__appendix__;
  return sections;
}

for (const doc of docs) {
  const markdown = readFileSync(doc.source, 'utf8');
  const sections = splitSections(markdown);
  const html = {};
  for (const [heading, text] of Object.entries(sections)) {
    html[heading] = String(await processor.process(text));
  }
  const outDir = resolve(hostDir, 'src/labs/generated');
  mkdirSync(outDir, { recursive: true });
  const body = `// Generated by scripts/build-lab-docs.mjs from docs/labs/. Do not edit.\n`
    + `export const ${doc.exportName}: Record<string, string> = ${JSON.stringify(html, null, 2)};\n`;
  writeFileSync(resolve(outDir, doc.out), body);
  console.log(`build-lab-docs: ${doc.out} (${Object.keys(html).length} sections)`);
}
