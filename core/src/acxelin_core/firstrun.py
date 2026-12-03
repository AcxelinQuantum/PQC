"""A console's guided first run: numbered steps that each do real work. A step is done when the product can see its result
(a CA exists, a service is saved) or, for a step with nothing to see (reading a verdict), when the product marks it after the
work succeeded. Progress lives in the product's data folder, so a restarted console resumes; Settings reopens a closed run."""
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional

from .files import write

FILE = "first-run.json"


@dataclass(frozen=True)
class Step:
    id: str
    title: str
    done: Optional[Callable[[], bool]] = None  # None: only the product (or the page, for this step) marks it


class FirstRun:
    def __init__(self, home, product, steps):
        self.path, self.product, self.steps = Path(home) / FILE, product, list(steps)

    def _saved(self):
        try:
            saved = json.loads(self.path.read_text(encoding="utf-8"))
            marked = [m for m in saved.get("marked", []) if isinstance(m, str)]
            return {"closed": saved.get("closed") is True, "marked": marked}
        except (OSError, ValueError, AttributeError):
            return {"closed": False, "marked": []}

    def _save(self, saved):
        write(self.path, json.dumps(saved, indent=1).encode())

    def _done(self, step, marked):
        return step.id in marked or bool(step.done and step.done())

    def state(self):
        saved = self._saved()
        rows = [{"id": s.id, "title": s.title, "done": self._done(s, saved["marked"])} for s in self.steps]
        current = next((r["id"] for r in rows if not r["done"]), None)
        return {"open": not saved["closed"] and current is not None, "current": current, "steps": rows}

    def mark(self, step_id):
        if step_id not in {s.id for s in self.steps}:
            raise ValueError(f"no first-run step {step_id}")
        saved = self._saved()
        if step_id not in saved["marked"]:
            self._save({**saved, "marked": saved["marked"] + [step_id]})

    def close(self):
        self._save({**self._saved(), "closed": True})

    def reopen(self):
        """Back to the first step not done: steps whose result still exists stay done, marked ones start over."""
        self._save({"closed": False, "marked": []})

    def _post(self, body):
        action, step = body.get("action"), body.get("step")
        if action == "close":
            self.close()
        elif action == "reopen":
            self.reopen()
        elif action == "done":
            found = next((s for s in self.steps if s.id == step), None)
            if not found:
                raise ValueError("unknown first-run step")
            if found.done:
                raise ValueError(f"{found.title}: this step is done when its work is, not when the page says so")
            self.mark(step)
        else:
            raise ValueError("action must be close, reopen or done")
        return 200, self.state()

    def routes(self):
        def wrap(fn):
            def handler(body):
                try:
                    return fn(body)
                except ValueError as e:
                    return 400, {"error": str(e)}
            return handler
        return {("GET", "/api/first-run"): lambda _: (200, self.state()), ("POST", "/api/first-run"): wrap(self._post)}
