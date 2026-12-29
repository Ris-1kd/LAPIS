import tempfile
import unittest
from pathlib import Path

from lapis.task_queue_dispatch import (
    discover_registered_task_dispatches,
    verify_registered_task_dispatch_edge,
)


class RegisteredTaskDispatchTests(unittest.TestCase):
    def _write(self, root: Path, relative: str, content: str) -> None:
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")

    def _dataset(self, root: Path) -> None:
        self._write(root, "taskq/__init__.py", '''
class Registry:
    def __init__(self):
        self.values = {}
    def __setitem__(self, key, value):
        self.values[key] = value
    def __getitem__(self, key):
        return self.values[key]
registry = Registry()
''')
        self._write(root, "taskq/models.py", "class Task: pass\n")
        self._write(root, "taskq/decorators.py", '''
import json
from . import registry
from .models import Task
def shared_task(function):
    def delayed_function(*args, **kwargs):
        Task.objects.create(task_name=name, args=json.dumps(args), kwargs=json.dumps(kwargs))
    name = function.__module__ + "." + function.__name__
    function.delay = delayed_function
    registry[name] = function
    return function
''')
        self._write(root, "taskq/worker.py", '''
import json
import threading
from . import registry
from .models import Task
class Foreman:
    def run_forever(self):
        self._run_forever()
    def _run_forever(self):
        self.create_workers()
    def create_workers(self):
        for task in Task.objects.all():
            function = registry[task.task_name]
            args = json.loads(task.args)
            kwargs = json.loads(task.kwargs)
            self.run_in_thread(task.id, function, *args, **kwargs)
    def run_in_thread(self, task_id, function, *args, **kwargs):
        def non_failing_function(*inner_args, **inner_kwargs):
            function(*inner_args, **inner_kwargs)
        threading.Thread(target=non_failing_function, args=args, kwargs=kwargs)
''')
        self._write(root, "app/tasks.py", '''
from taskq.decorators import shared_task
def write_path(path):
    open(path, "wb")
@shared_task
def assemble(bundle_checksum, chunk_checksums):
    write_path(bundle_checksum)
''')
        self._write(root, "app/views.py", '''
from app.tasks import assemble
def upload(request):
    checksum = request.path
    assemble.delay(checksum, [])
''')

    def test_detects_and_revalidates_registered_task_queue_path(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self._dataset(root)
            paths = discover_registered_task_dispatches(
                root, {"file": "app/views.py", "line": 3},
                sink_anchor={"file": "app/tasks.py", "line": 3},
            )

            self.assertEqual(len(paths), 1)
            proof = paths[0]
            self.assertTrue(proof["source_dispatch_verified"])
            self.assertEqual(proof["target"]["file"], "app/tasks.py")
            self.assertEqual(proof["target"]["function"], "assemble")
            self.assertEqual(proof["callsite"]["expr"], "assemble.delay(checksum, [])")

            edge = {
                "caller": proof["caller"],
                "callsite": proof["callsite"]["expr"],
                "boundary_callsite": (
                    f"{proof['callsite']['file']}:{proof['callsite']['line']}:"
                    f"{proof['callsite']['function']}:{proof['callsite']['expr']}"
                ),
                "callee": proof["target_identity"] + f"#line_{proof['target']['line']}",
                "callee_kind": "real_function",
                "semantic_role": "registered_task_queue_dispatch",
                "target": proof["target"],
                "framework_dispatch": proof,
            }
            verified = verify_registered_task_dispatch_edge(edge, root)
            self.assertEqual(verified.get("status"), "passed")

            edge["target"] = dict(edge["target"], function="different_task")
            rejected = verify_registered_task_dispatch_edge(edge, root)
            self.assertNotEqual(rejected.get("status"), "passed")


if __name__ == "__main__":
    unittest.main()
