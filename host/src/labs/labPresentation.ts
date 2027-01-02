export interface LabCredential {
  machine: string;
  username: string;
  password: string;
}

export interface LabTaskItem {
  id: string;
  title: string;
  body: string;
  challengeBody?: string;
  code?: string;
  hint?: string;
  docHtml?: string;
  /** 知识介绍 segment HTML; guided panel renders it under its own heading
   * when both segment fields are present, else falls back to docHtml. */
  knowledgeHtml?: string;
  /** 任务 segment HTML; see knowledgeHtml. */
  taskHtml?: string;
  cheatsheetHtml?: string;
}

export interface LabPresentation {
  id: string;
  title: string;
  domain: string;
  /** Lab 导读 HTML, shown above the first task in guided mode. */
  introHtml?: string;
  credentials: LabCredential[];
  tasks: LabTaskItem[];
}

export type LabMode = 'guided' | 'challenge';

export interface ModeProgress {
  idx: number;
  done: number[];
}

export interface LabProgressState {
  guided: ModeProgress;
  challenge: ModeProgress;
}

export function createFreshProgress(): ModeProgress {
  return { idx: 0, done: [] };
}

export function createFreshLabProgress(): LabProgressState {
  return {
    guided: createFreshProgress(),
    challenge: createFreshProgress()
  };
}

