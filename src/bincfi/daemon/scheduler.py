# SPDX-License-Identifier: BSD-2-Clause
"""When bincfid's jobs start: by priority (a process stopped in ld.so, then one about to start a
program, then prefetch), then by arrival, within prewarm's limits (deploy._put_parallel): at most
`jobs` at once, and a job starts when its estimated peak memory fits in REWRITE_BUDGET of the
memory available, less what the running jobs may still take. One job always runs, whatever the
memory. A prefetch job never starts while a waited-for job waits for room.
"""

from __future__ import annotations

from bincfi import deploy
from bincfi.daemon.jobs import PREFETCH, Job


class Scheduler:
    def __init__(self, jobs: int | None = None, budget: int | None = None):
        self.jobs = jobs or deploy.default_jobs()
        self.budget = budget
        self.queue: list[Job] = []
        self.running: dict[int, Job] = {}  # by pid

    def add(self, job: Job) -> None:
        self.queue.append(job)

    def order(self) -> list[Job]:
        self.queue.sort(key=lambda j: (j.priority, j.seq))
        return self.queue

    def position(self, job: Job) -> int:
        """1 for the next to start, 0 for a running job."""
        if job.pid:
            return 0
        return self.order().index(job) + 1 if job in self.queue else 0

    def room(self) -> float:
        if self.budget is not None:
            return self.budget - sum(j.estimate for j in self.running.values())
        return deploy.available_memory() * deploy.REWRITE_BUDGET - sum(j.to_come() for j in self.running.values())

    def ready(self, everything: bool = False) -> list[Job]:
        """The jobs to start now, taken off the queue. `everything`: every waited-for job,
        whatever the limits (the service is stopping: the processes are stopped now)."""
        out: list[Job] = []
        queue = self.order()
        if everything:
            out = [j for j in queue if j.waiters]
        else:
            if not self.running and queue:
                out.append(queue[0])
            left = None
            blocked = False
            for j in queue:
                if j in out:
                    continue
                if len(self.running) + len(out) >= self.jobs:
                    break
                if j.priority == PREFETCH and blocked:
                    break
                if left is None:
                    left = self.room() - sum(o.estimate for o in out)
                if j.estimate <= left:
                    out.append(j)
                    left -= j.estimate
                elif j.priority < PREFETCH:
                    blocked = True
        for j in out:
            self.queue.remove(j)
        return out

    def drop(self, job: Job) -> None:
        if job in self.queue:
            self.queue.remove(job)
        self.running.pop(job.pid, None)
