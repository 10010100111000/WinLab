import { t, hostLang } from '../../i18n';
import { useEffect, useRef } from 'react';
import type { LabMode, LabTaskItem, ModeProgress } from '../../labs/labPresentation';
import type { CheckEvaluationResult } from '../../engine/validation/LabEvaluator';
import {
  BackIcon,
  CheckIcon,
  ChevronLeftIcon,
  ChevronRightIcon,
  HintIcon,
  TasksIcon
} from './icons';

export type TaskPanelView = 'task' | 'all' | 'complete' | 'cheatsheet';

interface TaskPanelProps {
  tasks: LabTaskItem[];
  /** Lab 导读 HTML (LabPackageSpec.introHtml); guided mode shows it above
   * the first task. Caller passes spec.introHtml through. */
  introHtml?: string;
  mode: LabMode;
  progress: ModeProgress;
  view: TaskPanelView;
  hintOpen: boolean;
  checking: boolean;
  checkResult: CheckEvaluationResult | null;
  collapsed: boolean;
  onSetCollapsed: (collapsed: boolean) => void;
  onGoToTask: (index: number) => void;
  onSetView: (view: TaskPanelView) => void;
  onPrimaryCheck: () => void;
  onToggleHint: () => void;
  onSwitchMode: () => void;
  onRunAgain: () => void;
}

export function TaskPanel({
  tasks,
  introHtml,
  mode,
  progress,
  view,
  hintOpen,
  checking,
  checkResult,
  collapsed,
  onSetCollapsed,
  onGoToTask,
  onSetView,
  onPrimaryCheck,
  onToggleHint,
  onSwitchMode,
  onRunAgain
}: TaskPanelProps) {
  const scrollRef = useRef<HTMLDivElement | null>(null);
  const savedScrollTop = useRef(0);
  const hintCardRef = useRef<HTMLDivElement | null>(null);

  const doneSet = new Set(progress.done);
  const countLabel = `${doneSet.size}/${tasks.length}`;
  const currentTask = tasks[progress.idx] ?? tasks[0];
  const nextTask = tasks[progress.idx + 1] ?? null;

  useEffect(() => {
    if (scrollRef.current) {
      scrollRef.current.scrollTop = 0;
    }
  }, [progress.idx, view, mode]);

  useEffect(() => {
    if (hintOpen && hintCardRef.current) {
      hintCardRef.current.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    }
  }, [hintOpen]);

  const handleCollapse = () => {
    if (scrollRef.current) savedScrollTop.current = scrollRef.current.scrollTop;
    onSetCollapsed(true);
  };

  const handleExpand = () => {
    onSetCollapsed(false);
    requestAnimationFrame(() => {
      if (scrollRef.current) scrollRef.current.scrollTop = savedScrollTop.current;
    });
  };

  const taskBody = mode === 'challenge' && currentTask?.challengeBody
    ? currentTask.challengeBody
    : currentTask?.body ?? '';

  return (
    <aside className="side" aria-label={t('Lab panel')}>
      <button
        className="rail"
        type="button"
        aria-label={t('Expand Tasks panel')}
        aria-expanded={!collapsed}
        title={t('Expand Tasks panel')}
        onClick={handleExpand}
      >
        <span className="rail-chev" aria-hidden="true">
          <ChevronLeftIcon />
        </span>
        <span className="rail-label">
          {t('Tasks')} <span className="rail-count">{countLabel}</span>
        </span>
      </button>

      <div className="panel-inner">
        <div className="panel-tabs">
          <button
            type="button"
            className={`panel-tab${view !== 'cheatsheet' ? ' active' : ''}`}
            aria-pressed={view !== 'cheatsheet'}
            onClick={() => onSetView('task')}
          >
            <TasksIcon />
            {t('Tasks')} <span className="tab-count">{countLabel}</span>
          </button>
          <button
            type="button"
            className={`panel-tab${view === 'cheatsheet' ? ' active' : ''}`}
            aria-pressed={view === 'cheatsheet'}
            onClick={() => onSetView('cheatsheet')}
          >
            {t('Cheatsheet')}
          </button>
          <button
            className="icon-btn collapse-btn"
            type="button"
            aria-label={t('Collapse Tasks panel')}
            aria-expanded={!collapsed}
            title={t('Collapse Tasks panel')}
            onClick={handleCollapse}
          >
            <ChevronRightIcon />
          </button>
        </div>

        <div className="panel-scroll" ref={scrollRef}>
          {view === 'complete' && (
            <div className="complete">
              <div className="complete-badge">
                <CheckIcon size={36} strokeWidth={2.6} />
              </div>
              <h2>{t('Lab complete')}</h2>
              <p>
                {hostLang() === 'zh' ? `已完成 ${doneSet.size}/${tasks.length} 个任务。` : `${doneSet.size} of ${tasks.length} tasks done.`}
              </p>
              <button type="button" className="btn-orange" onClick={onRunAgain}>
                {t('Run it again')}
              </button>
            </div>
          )}

          {view === 'all' && (
            <>
              <button
                type="button"
                className="back-link"
                onClick={() => onSetView('task')}
              >
                <BackIcon />
                {t('Back to current task')}
              </button>
              <div className="eyebrow-row">
                <span className="eyebrow">{t('All tasks')}</span>
                <span className="eyebrow">
                  {hostLang() === 'zh' ? `已完成 ${doneSet.size}/${tasks.length}` : `${doneSet.size} of ${tasks.length} done`}
                </span>
              </div>
              <div className="task-list">
                {tasks.map((task, idx) => {
                  const isDone = doneSet.has(idx);
                  const isCurrent = idx === progress.idx;
                  return (
                    <button
                      key={task.id}
                      type="button"
                      className={`task-row${isCurrent ? ' current' : ''}`}
                      onClick={() => onGoToTask(idx)}
                    >
                      <span className={`task-num${isDone ? ' done' : ''}`}>
                        {isDone ? <CheckIcon /> : idx + 1}
                      </span>
                      <span>{t(task.title).replace(/^Task \d+(（[^）]*）)?：/, '')}</span>
                    </button>
                  );
                })}
              </div>
            </>
          )}

          {view === 'cheatsheet' && currentTask && (
            <>
              <div className="eyebrow-row">
                <span className="eyebrow">
                  {hostLang() === 'zh' ? `任务 ${progress.idx + 1}/${tasks.length} · Cheatsheet` : `Task ${progress.idx + 1} of ${tasks.length} · Cheatsheet`}
                </span>
              </div>
              <h2 className="task-title">{t(currentTask.title)}</h2>
              {currentTask.cheatsheetHtml ? (
                <div
                  className="markdown-body lab-doc cheatsheet-body"
                  dangerouslySetInnerHTML={{ __html: currentTask.cheatsheetHtml }}
                />
              ) : (
                <p className="cheatsheet-empty">{t('No cheatsheet for this task yet. Reference material is being added lab by lab; use the task text and hint for now.')}</p>
              )}
            </>
          )}

          {view === 'task' && currentTask && (
            <>
              <div className="eyebrow-row">
                <span className="eyebrow">
                  {hostLang() === 'zh' ? `任务 ${progress.idx + 1}/${tasks.length}` : `Task ${progress.idx + 1} of ${tasks.length}`}
                </span>
                <button
                  type="button"
                  className="all-tasks-link"
                  onClick={() => onSetView('all')}
                >
                  {t('All tasks')}
                </button>
              </div>
              {mode === 'guided' && progress.idx === 0 && introHtml && (
                <div
                  className="markdown-body lab-doc lab-intro"
                  dangerouslySetInnerHTML={{ __html: introHtml }}
                />
              )}
              <h2 className="task-title">{t(currentTask.title)}</h2>
              <div className="task-body">
                {mode === 'guided' && currentTask.knowledgeHtml && currentTask.taskHtml ? (
                  <>
                    <div className="markdown-body lab-doc lab-doc-knowledge">
                      <h3>{hostLang() === 'zh' ? '知识介绍' : 'Knowledge'}</h3>
                      <div dangerouslySetInnerHTML={{ __html: currentTask.knowledgeHtml }} />
                    </div>
                    <div className="markdown-body lab-doc lab-doc-task">
                      <h3>{hostLang() === 'zh' ? '任务' : 'Task'}</h3>
                      <div dangerouslySetInnerHTML={{ __html: currentTask.taskHtml }} />
                    </div>
                  </>
                ) : mode === 'guided' && currentTask.docHtml ? (
                  <div
                    className="markdown-body lab-doc"
                    dangerouslySetInnerHTML={{ __html: currentTask.docHtml }}
                  />
                ) : (
                  <>
                    <p>{t(taskBody)}</p>
                    {mode === 'guided' && currentTask.code && (
                      <code className="code-block">{currentTask.code}</code>
                    )}
                  </>
                )}
              </div>
              {checkResult && !checkResult.passed && checkResult.items.length > 0 && (
                <div className="check-feedback" role="status">
                  <div className="check-feedback-head">{t('Not quite yet')}</div>
                  <ul className="check-feedback-list">
                    {checkResult.items.map((item, i) => (
                      <li
                        key={`${item.label}-${i}`}
                        className={`check-feedback-item ${item.passed ? 'ok' : 'fail'}`}
                      >
                        <span className="check-feedback-mark" aria-hidden="true">
                          {item.passed ? '✓' : '✗'}
                        </span>
                        <div>
                          <span>{t(item.label)}</span>
                          {item.detail && (
                            <span className="check-feedback-detail">{t(item.detail)}</span>
                          )}
                        </div>
                      </li>
                    ))}
                  </ul>
                </div>
              )}
              {hintOpen && currentTask.hint && (
                <div className="hint-card" ref={hintCardRef}>
                  <div className="hint-label">{t('Hint')}</div>
                  {t(currentTask.hint)}
                </div>
              )}
            </>
          )}
        </div>

        {view !== 'complete' && (
          <div className="panel-footer">
            <button
              type="button"
              className="primary-btn"
              disabled={checking}
              onClick={onPrimaryCheck}
            >
              {checking ? (
                <>
                  <span className="spinner" />
                  {t('Checking…')}
                </>
              ) : (
                t('Check')
              )}
            </button>
            <div className="footer-sub">
              <button
                type="button"
                className="hint-btn"
                aria-expanded={hintOpen}
                onClick={onToggleHint}
              >
                <HintIcon />
                {hintOpen ? t('Hide hint') : t('Get a hint')}
              </button>
              <button
                type="button"
                className="switch-pill"
                onClick={onSwitchMode}
              >
                {mode === 'challenge' ? t('Switch to guided') : t('Switch to challenge')}
              </button>
            </div>
            <div className="footer-upnext">
              <div className="up-next">
                {hostLang() === 'zh' ? '下一个：' : 'Up next: '}<b>{nextTask ? t(nextTask.title) : t('Lab complete')}</b>
              </div>
            </div>
          </div>
        )}
      </div>
    </aside>
  );
}
