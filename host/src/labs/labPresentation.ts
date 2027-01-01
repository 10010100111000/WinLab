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
  cheatsheetHtml?: string;
}

export interface LabPresentation {
  id: string;
  title: string;
  domain: string;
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

