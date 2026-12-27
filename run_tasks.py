import json
import ctypes
import os
import sys
from pathlib import Path

from agent.core import respond


_PROCESS_JOB = None


def _enable_windows_process_tree_cleanup(kernel32=None):
    """Contain MCP descendants so evaluator termination of this process kills them too."""
    global _PROCESS_JOB
    if os.name != "nt":
        return None
    if kernel32 is None:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    class BasicLimit(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", ctypes.c_longlong),
            ("PerJobUserTimeLimit", ctypes.c_longlong),
            ("LimitFlags", ctypes.c_uint32),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", ctypes.c_uint32),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", ctypes.c_uint32),
            ("SchedulingClass", ctypes.c_uint32),
        ]

    class IoCounters(ctypes.Structure):
        _fields_ = [(name, ctypes.c_uint64) for name in (
            "ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
            "ReadTransferCount", "WriteTransferCount", "OtherTransferCount",
        )]

    class ExtendedLimit(ctypes.Structure):
        _fields_ = [
            ("BasicLimitInformation", BasicLimit),
            ("IoInfo", IoCounters),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    job = kernel32.CreateJobObjectW(None, None)
    if not job:
        raise OSError(ctypes.get_last_error(), "CreateJobObjectW failed")
    limits = ExtendedLimit()
    limits.BasicLimitInformation.LimitFlags = 0x00002000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    if not kernel32.SetInformationJobObject(job, 9, ctypes.byref(limits), ctypes.sizeof(limits)):
        error = ctypes.get_last_error()
        kernel32.CloseHandle(job)
        raise OSError(error, "SetInformationJobObject failed")
    if not kernel32.AssignProcessToJobObject(job, kernel32.GetCurrentProcess()):
        error = ctypes.get_last_error()
        kernel32.CloseHandle(job)
        raise OSError(error, "AssignProcessToJobObject failed; MCP descendants are not contained")
    _PROCESS_JOB = job
    return job


def _close_windows_process_tree_cleanup():
    global _PROCESS_JOB
    if _PROCESS_JOB is not None:
        job, _PROCESS_JOB = _PROCESS_JOB, None
        ctypes.WinDLL("kernel32", use_last_error=True).CloseHandle(job)


def _load_tasks(path: str) -> list[dict]:
    try:
        with open(path, encoding="utf-8") as source:
            tasks = json.load(source)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Malformed task JSON in {path}: line {exc.lineno}, column {exc.colno}: {exc.msg}") from exc
    except OSError as exc:
        raise ValueError(f"Could not read task file {path}: {exc}") from exc

    if not isinstance(tasks, list):
        raise ValueError("Unexpected task JSON shape: top-level value must be a list.")
    for index, task in enumerate(tasks):
        if not isinstance(task, dict):
            raise ValueError(f"Unexpected task shape at index {index}: task must be an object.")
        if not isinstance(task.get("id"), str) or not task["id"].strip():
            raise ValueError(f"Unexpected task shape at index {index}: id must be a non-empty string.")
        messages = task.get("messages")
        if not isinstance(messages, list):
            raise ValueError(f"Unexpected task shape at index {index}: messages must be a list.")
        for message_index, message in enumerate(messages):
            if not isinstance(message, dict):
                raise ValueError(
                    f"Unexpected task shape at index {index}, message {message_index}: message must be an object."
                )
            if not isinstance(message.get("user"), str) or not message["user"].strip():
                raise ValueError(
                    f"Unexpected task shape at index {index}, message {message_index}: user must be a non-empty string."
                )
            if not isinstance(message.get("text"), str):
                raise ValueError(
                    f"Unexpected task shape at index {index}, message {message_index}: text must be a string."
                )
    return tasks


def _main_impl() -> int:
    if len(sys.argv) != 3:
        print("Usage: python run_tasks.py <tasks.json> <results.json>", file=sys.stderr)
        return 2
    tasks_path, results_path = sys.argv[1], sys.argv[2]
    try:
        tasks = _load_tasks(tasks_path)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 1

    results = []
    for task in tasks:
        replies = []
        for message_index, message in enumerate(task["messages"]):
            try:
                reply = respond(task["id"], message["user"], message["text"])
            except Exception as exc:
                print(
                    f"Task {task['id']}, message {message_index}: "
                    f"response failed ({type(exc).__name__}).",
                    file=sys.stderr,
                )
                return 1
            replies.append(reply)
        results.append({"id": task["id"], "replies": replies})

    try:
        Path(results_path).parent.mkdir(parents=True, exist_ok=True)
        with open(results_path, "w", encoding="utf-8") as destination:
            json.dump(results, destination, indent=2, ensure_ascii=False)
    except OSError as exc:
        print(f"Could not write results file {results_path}: {exc}", file=sys.stderr)
        return 1
    return 0


def main() -> int:
    try:
        _enable_windows_process_tree_cleanup()
    except OSError as exc:
        # Some hosts place the runner in a non-nestable job. MCP stdio is still
        # parent-owned, so process termination closes the pipe and the server
        # exits on EOF; do not turn a containment limitation into zero task calls.
        print(f"Windows job containment unavailable; MCP will shut down on stdio EOF: {exc}", file=sys.stderr)
    try:
        return _main_impl()
    finally:
        _close_windows_process_tree_cleanup()


if __name__ == "__main__":
    raise SystemExit(main())
