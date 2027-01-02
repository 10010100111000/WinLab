/**
 * Build-time Markdown -> HTML for lab lesson docs.
 * Source of truth is docs/labs/*.md; this script renders each `##` section
 * with unified (remark-parse + remark-gfm + remark-rehype +
 * rehype-highlight + rehype-stringify) and writes the frozen HTML into
 * src/labs/generated/, which presets import. Runs via prebuild/predev.
 *
 * Per section it also exports knowledge/task segment maps: a section that
 * carries `### 知识介绍` / `### 任务` subheadings is split at those lines
 * (the subheading lines themselves are stripped; the panel renders its own
 * small headings). Sections without those subheadings get no key in either
 * map, so presets/panel fall back to the whole-section DOC_SECTIONS HTML,
 * which is always emitted unchanged.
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
  { source: resolve(hostDir, '../docs/labs/WinLab-Lab30.md'), out: 'lab30Doc.ts', exportName: 'LAB30_DOC_SECTIONS' },
  { source: resolve(hostDir, '../docs/labs/WinLab-Lab31.md'), out: 'lab31Doc.ts', exportName: 'LAB31_DOC_SECTIONS' },
  { source: resolve(hostDir, '../docs/labs/WinLab-Lab32.md'), out: 'lab32Doc.ts', exportName: 'LAB32_DOC_SECTIONS' },
  { source: resolve(hostDir, '../docs/labs/WinLab-Lab33.md'), out: 'lab33Doc.ts', exportName: 'LAB33_DOC_SECTIONS' },
  { source: resolve(hostDir, '../docs/labs/WinLab-Lab34.md'), out: 'lab34Doc.ts', exportName: 'LAB34_DOC_SECTIONS' },
  { source: resolve(hostDir, '../docs/labs/WinLab-Lab35.md'), out: 'lab35Doc.ts', exportName: 'LAB35_DOC_SECTIONS' }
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

// Split one `##` section's Markdown at its `### 知识介绍` / `### 任务`
// subheadings. Returns { knowledge?, task? } segment Markdown (subheading
// lines stripped), or {} when the section has neither subheading. Text
// before the first subheading is prepended to the knowledge segment (or to
// the task segment when there is no knowledge segment) so nothing is lost;
// other `###` subheadings stay inside whichever segment they fall in, and
// heading-looking lines inside fenced code blocks are not split points.
function splitKnowledgeTask(text) {
  const buckets = { preamble: [], knowledge: null, task: null };
  let current = 'preamble';
  let inFence = false;
  for (const line of text.split('\n')) {
    if (/^\s*(```|~~~)/.test(line)) inFence = !inFence;
    if (!inFence) {
      const match = line.match(/^###\s+(知识介绍|任务)\s*$/);
      if (match) {
        current = match[1] === '知识介绍' ? 'knowledge' : 'task';
        buckets[current] ??= [];
        continue;
      }
    }
    buckets[current].push(line);
  }
  if (!buckets.knowledge && !buckets.task) return {};
  const preamble = buckets.preamble.join('\n').trim();
  const segments = {};
  for (const key of ['knowledge', 'task']) {
    if (!buckets[key]) continue;
    const body = buckets[key].join('\n').trim();
    const withPreamble = preamble && (key === 'knowledge' || !buckets.knowledge)
      ? [preamble, body].filter(Boolean).join('\n\n')
      : body;
    if (withPreamble) segments[key] = withPreamble;
  }
  return segments;
}

// Cheatsheet extraction: same source docs, no second copy to maintain.
// Per task section keep only reference material: command blocks, the
// parameter bullet list that follows them in the lesson, and sample
// output blocks. Narrative steps / exercises are deliberately excluded
// so the cheatsheet is a reference, not the answer walkthrough.
function extractCheatsheet(text) {
  const commands = [];
  const outputs = [];
  const params = [];
  const seenParam = new Set();
  const fence = /```(cmd|powershell|text)\n([\s\S]*?)```/g;
  let m;
  while ((m = fence.exec(text)) !== null) {
    const body = m[2].trim();
    if (!body) continue;
    if (m[1] === 'text') outputs.push(body);
    else if (!commands.some(c => c.body === body)) commands.push({ lang: m[1], body });
  }
  for (const line of text.split('\n')) {
    const bullet = line.match(/^-\s+(`[^`]+`.*)$/);
    if (bullet && !seenParam.has(bullet[1])) {
      seenParam.add(bullet[1]);
      params.push('- ' + bullet[1]);
    }
  }
  if (!commands.length && !params.length && !outputs.length) return '';
  const parts = [];
  if (commands.length) {
    parts.push('### 常用命令\n');
    for (const c of commands) parts.push('```' + c.lang + '\n' + c.body + '\n```\n');
  }
  if (params.length) parts.push('### 参数说明\n\n' + params.join('\n') + '\n');
  if (outputs.length) {
    parts.push('### 输出示例\n');
    for (const o of outputs) parts.push('```text\n' + o + '\n```\n');
  }
  return parts.join('\n');
}

for (const [docIndex, doc] of docs.entries()) {
  const markdown = readFileSync(doc.source, 'utf8');
  const sections = splitSections(markdown);
  const html = {};
  const knowledgeHtml = {};
  const taskHtml = {};
  // Segment Markdown per heading, kept for cheatsheet extraction below.
  const segmentsByHeading = {};
  for (const [heading, text] of Object.entries(sections)) {
    html[heading] = String(await processor.process(text));
    const segments = splitKnowledgeTask(text);
    segmentsByHeading[heading] = segments;
    if (segments.knowledge) knowledgeHtml[heading] = String(await processor.process(segments.knowledge));
    if (segments.task) taskHtml[heading] = String(await processor.process(segments.task));
  }
  const outDir = resolve(hostDir, 'src/labs/generated');
  mkdirSync(outDir, { recursive: true });
  // Cheatsheet rollout: Lab 01-07 and 31-35; other labs export an empty map
  // (panel shows the empty state) so unused reference data stays out of
  // the bundle until their presets attach it. Extraction prefers the
  // section's 任务 segment (commands/params/output live there once a lesson
  // is split) and falls back to the whole section when the task segment
  // yields nothing or the section is not split.
  const cheatsheet = {};
  for (const [heading, text] of (docIndex < 7 || docIndex >= 29) ? Object.entries(sections) : []) {
    const taskSegment = segmentsByHeading[heading]?.task;
    const sheet = (taskSegment && extractCheatsheet(taskSegment)) || extractCheatsheet(text);
    if (sheet) cheatsheet[heading] = String(await processor.process(sheet));
  }
  // Independent/comprehensive tasks have no commands of their own; give
  // them the whole-lab reference aggregate instead of an empty sheet.
  const aggregateSource = Object.entries(sections)
    .filter(([heading]) => heading.startsWith('Task '))
    .map(([heading, text]) => segmentsByHeading[heading]?.task ?? text)
    .join('\n');
  const aggregate = (docIndex < 7 || docIndex >= 29)
    ? extractCheatsheet(aggregateSource) || extractCheatsheet(
      Object.entries(sections)
        .filter(([heading]) => heading.startsWith('Task '))
        .map(([, text]) => text)
        .join('\n')
    )
    : '';
  if (aggregate) cheatsheet['__lab__'] = String(await processor.process(aggregate));
  const cheatsheetName = doc.exportName.replace('_DOC_SECTIONS', '_CHEATSHEET_SECTIONS');
  const knowledgeName = doc.exportName.replace('_DOC_SECTIONS', '_KNOWLEDGE_SECTIONS');
  const taskName = doc.exportName.replace('_DOC_SECTIONS', '_TASK_SECTIONS');
  const body = `// Generated by scripts/build-lab-docs.mjs from docs/labs/. Do not edit.\n`
    + `export const ${doc.exportName}: Record<string, string> = ${JSON.stringify(html, null, 2)};\n`
    + `export const ${knowledgeName}: Record<string, string> = ${JSON.stringify(knowledgeHtml, null, 2)};\n`
    + `export const ${taskName}: Record<string, string> = ${JSON.stringify(taskHtml, null, 2)};\n`
    + `export const ${cheatsheetName}: Record<string, string> = ${JSON.stringify(cheatsheet, null, 2)};\n`;
  writeFileSync(resolve(outDir, doc.out), body);
  console.log(`build-lab-docs: ${doc.out} (${Object.keys(html).length} sections, ${Object.keys(knowledgeHtml).length} knowledge, ${Object.keys(taskHtml).length} task)`);
}
