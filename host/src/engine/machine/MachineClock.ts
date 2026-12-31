/** Elapsed time belongs to the machine. Calendar conversion belongs to its OS. */
export class MachineClock {
  private offset = 0;
  private readonly listeners = new Set<() => void>();

  constructor(private readonly source: () => number = Date.now) {}

  now(): Date {
    return new Date(this.source() + this.offset);
  }

  advance(milliseconds: number): void {
    if (!Number.isSafeInteger(milliseconds) || milliseconds < 0 ||
        !Number.isFinite(new Date(this.now().getTime() + milliseconds).getTime())) {
      throw new RangeError('Invalid machine clock interval');
    }
    this.offset += milliseconds;
    for (const listener of this.listeners) listener();
  }

  onAdvance(listener: () => void): () => void {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }
}
