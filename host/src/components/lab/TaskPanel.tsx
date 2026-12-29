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

export type TaskPanelView = 'task' | 'all' | 'complete';

interface TaskPanelProps {
  tasks: LabTaskItem[];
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
    <aside className="side" aria-label="Lab panel">
      <button
        className="rail"
        type="button"
        aria-label="Expand Tasks panel"
        aria-expanded={!collapsed}
        title="Expand Tasks panel"
        onClick={handleExpand}
      >
        <span className="rail-chev" aria-hidden="true">
          <ChevronLeftIcon />
        </span>
        <span className="rail-label">
          Tasks <span className="rail-count">{countLabel}</span>
        </span>
      </button>

      <div className="panel-inner">
        <div className="panel-tabs">
          <span className="panel-tab">
            <TasksIcon />
            Tasks <span className="tab-count">{countLabel}</span>
          </span>
          <button
            className="icon-btn collapse-btn"
            type="button"
            aria-label="Collapse Tasks panel"
            aria-expanded={!collapsed}
            title="Collapse Tasks panel"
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
              <h2>Lab complete</h2>
              <p>
                {doneSet.size} of {tasks.length} tasks done.
              </p>
              <button type="button" className="btn-orange" onClick={onRunAgain}>
                Run it again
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
                Back to current task
              </button>
              <div className="eyebrow-row">
                <span className="eyebrow">All tasks</span>
                <span className="eyebrow">
                  {doneSet.size} of {tasks.length} done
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
                      <span>{task.title}</span>
                    </button>
                  );
                })}
              </div>
            </>
          )}

          {view === 'task' && currentTask && (
            <>
              <div className="eyebrow-row">
                <span className="eyebrow">
                  Task {progress.idx + 1} of {tasks.length}
                </span>
                <button
                  type="button"
                  className="all-tasks-link"
                  onClick={() => onSetView('all')}
                >
                  All tasks
                </button>
              </div>
              <h2 className="task-title">{currentTask.title}</h2>
              <div className="task-body">
                <p>{taskBody}</p>
                {mode === 'guided' && currentTask.code && (
                  <code className="code-block">{currentTask.code}</code>
                )}
              </div>
              {checkResult && !checkResult.passed && checkResult.items.length > 0 && (
                <div className="check-feedback" role="status">
                  <div className="check-feedback-head">Not quite yet</div>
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
                          <span>{item.label}</span>
                          {item.detail && (
                            <span className="check-feedback-detail">{item.detail}</span>
                          )}
                        </div>
                      </li>
                    ))}
                  </ul>
                </div>
              )}
              {hintOpen && currentTask.hint && (
                <div className="hint-card" ref={hintCardRef}>
                  <div className="hint-label">Hint</div>
                  {currentTask.hint}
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
                  Checking…
                </>
              ) : (
                'Check'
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
                {hintOpen ? 'Hide hint' : 'Get a hint'}
              </button>
              <button
                type="button"
                className="switch-pill"
                onClick={onSwitchMode}
              >
                {mode === 'challenge' ? 'Switch to guided' : 'Switch to challenge'}
              </button>
            </div>
            <div className="footer-upnext">
              <div className="up-next">
                Up next: <b>{nextTask ? nextTask.title : 'Lab complete'}</b>
              </div>
            </div>
          </div>
        )}
      </div>
    </aside>
  );
}
