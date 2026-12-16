"""Exercise two fixed, unprivileged pods in an explicitly selected namespace."""

import argparse
import json
import subprocess
import sys
import time
import uuid


IMAGE = "busybox:1.37.0@sha256:5b0da975d434fb4475a57a353c505122dffbe8b066b7414a3a4391e20bc41028"


def manifest(negative=False):
    name = "lifecycle-" + uuid.uuid4().hex
    return {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": name, "labels": {"smoke-run": name}},
        "spec": {
            "restartPolicy": "Never",
            "activeDeadlineSeconds": 60,
            "automountServiceAccountToken": False,
            "enableServiceLinks": False,
            "securityContext": {
                "runAsNonRoot": True,
                "runAsUser": 65532,
                "runAsGroup": 65532,
                "seccompProfile": {"type": "RuntimeDefault"},
            },
            "containers": [
                {
                    "name": "check",
                    "image": IMAGE,
                    "command": ["/bin/false"] if negative else ["/bin/echo", "lifecycle-ok"],
                    "resources": {
                        "requests": {"cpu": "10m", "memory": "8Mi"},
                        "limits": {"cpu": "100m", "memory": "32Mi"},
                    },
                    "securityContext": {
                        "allowPrivilegeEscalation": False,
                        "readOnlyRootFilesystem": True,
                        "capabilities": {"drop": ["ALL"]},
                    },
                }
            ],
        },
    }


def client(context, namespace):
    def call(*args, body=None):
        command = [
            "kubectl",
            "--context",
            context,
            "--namespace",
            namespace,
            "--request-timeout=10s",
            *args,
        ]
        result = subprocess.run(  # noqa: S603 - fixed kubectl commands without a shell
            command, input=body, capture_output=True, text=True, timeout=20, check=False
        )
        if result.returncode:
            detail = result.stderr.strip() or result.stdout.strip()
            raise RuntimeError(f"{' '.join(args)} failed ({detail})")
        return result.stdout.strip()

    return call


def exercise(call, negative, timeout=90):
    pod = manifest(negative)
    name = pod["metadata"]["name"]
    sys.stderr.write(f"Checking {name}\n")
    try:
        call("create", "-f", "-", body=json.dumps(pod))
        deadline = time.monotonic() + timeout
        while True:
            current = json.loads(call("get", "pod", name, "-o", "json"))
            status = current.get("status", {})
            states = [
                c["state"] for c in status.get("containerStatuses", []) if c["name"] == "check"
            ]
            state = states[0] if states else {}
            phase = status.get("phase")
            if phase in ("Succeeded", "Failed"):
                actual = (phase, state.get("terminated", {}).get("exitCode"))
                expected = ("Failed", 1) if negative else ("Succeeded", 0)
                if actual != expected:
                    raise RuntimeError(f"{name} expected {expected}, got {actual} {state}")
                return
            if time.monotonic() >= deadline:
                raise TimeoutError(f"{name} timed out in {phase} {state}")
            time.sleep(1)
    finally:
        # A timed-out create may have reached the API. Only remove our labeled pod.
        try:
            cleanup(call, name)
        except Exception as error:
            raise RuntimeError(f"Cleanup unconfirmed for {name} ({error})") from error


def cleanup(call, name):
    query = ("get", "pod", name, "--ignore-not-found", "-o", "json")
    raw = call(*query)
    if not raw:
        return
    if json.loads(raw)["metadata"].get("labels", {}).get("smoke-run") != name:
        raise RuntimeError("ownership label missing or changed")
    call("delete", "pod", name, "--ignore-not-found", "--wait=false")
    deadline = time.monotonic() + 45
    while call(*query):
        if time.monotonic() >= deadline:
            raise TimeoutError("pod still present")
        time.sleep(1)


def run(call):
    for verb in ("get", "create", "delete"):
        if call("auth", "can-i", verb, "pods") != "yes":
            raise RuntimeError(f"Cannot {verb} pods")
    for negative in (False, True):
        exercise(call, negative)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--context", required=True)
    parser.add_argument("--namespace", required=True)
    options = parser.parse_args()
    if not options.context.strip() or not options.namespace.strip():
        parser.error("context and namespace must be nonempty")
    try:
        run(client(options.context, options.namespace))
    except (RuntimeError, OSError, ValueError, subprocess.TimeoutExpired) as exc:
        sys.exit(str(exc))
    sys.stdout.write("Both pod checks and cleanup passed.\n")
