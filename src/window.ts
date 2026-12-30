import type { LogEvent } from "./types";

/**
 * Finds events that belong to a burst: a stretch of `windowMs` holding at least
 * `min` events (or `min` different values, when `distinct` is given).
 *
 * Two pointers slide over the time-sorted list, so this is O(n) rather than
 * re-counting the window for every event.
 */
export function eventsInBursts(
  events: LogEvent[],
  windowMs: number,
  min: number,
  distinct?: (e: LogEvent) => string,
): LogEvent[] {
  const result: LogEvent[] = [];
  const seen = new Map<string, number>();
  let left = 0;
  let total = 0;
  let nextToAdd = 0; // everything before this index has already been considered

  for (let right = 0; right < events.length; right++) {
    total += events[right].count;
    if (distinct) {
      const key = distinct(events[right]);
      seen.set(key, (seen.get(key) ?? 0) + 1);
    }

    while (events[right].time - events[left].time > windowMs) {
      total -= events[left].count;
      if (distinct) {
        const key = distinct(events[left]);
        const n = seen.get(key)! - 1;
        if (n) seen.set(key, n);
        else seen.delete(key);
      }
      left++;
    }

    if ((distinct ? seen.size : total) >= min) {
      for (let i = Math.max(left, nextToAdd); i <= right; i++) result.push(events[i]);
      nextToAdd = right + 1;
    }
  }
  return result;
}

export function groupBy(events: LogEvent[], key: (e: LogEvent) => string): Map<string, LogEvent[]> {
  const groups = new Map<string, LogEvent[]>();
  for (const e of events) {
    const k = key(e);
    const group = groups.get(k);
    if (group) group.push(e);
    else groups.set(k, [e]);
  }
  return groups;
}

export const countOf = (events: LogEvent[]) => events.reduce((n, e) => n + e.count, 0);
