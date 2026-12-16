import json
import unittest
from unittest.mock import Mock, patch

from . import smoke


def response(code):
    if code is None:
        return {"phase": "Pending"}
    return {
        "phase": "Failed" if code else "Succeeded",
        "containerStatuses": [{"name": "check", "state": {"terminated": {"exitCode": code}}}],
    }


class Cluster:
    def __init__(self, codes):
        self.codes = iter(codes)
        self.pod = None
        self.deleted = []
        self.created = []

    def __call__(self, action, *args, body=None):
        if action == "auth":
            return "yes"
        if action == "create":
            self.pod = json.loads(body)
            self.created.append(self.pod)
            return ""
        if action == "get":
            if not self.pod:
                return ""
            if "--ignore-not-found" not in args:
                self.pod["status"] = response(next(self.codes))
            return json.dumps(self.pod)
        if action == "delete":
            self.deleted.append(args[1])
            self.pod = None
            return ""
        raise AssertionError(action)


class SmokeTests(unittest.TestCase):
    @patch.object(smoke.time, "sleep")
    def test_lifecycle(self, sleep):
        cluster = Cluster([None, 0, 1])
        smoke.run(cluster)
        sleep.assert_called_once_with(1)
        self.assertEqual(cluster.deleted, [p["metadata"]["name"] for p in cluster.created])
        self.assertEqual(len(set(cluster.deleted)), 2)
        for pod, program in zip(cluster.created, ["/bin/echo", "/bin/false"], strict=True):
            spec = pod["spec"]
            self.assertFalse(spec["automountServiceAccountToken"])
            self.assertTrue(spec["securityContext"]["runAsNonRoot"])
            container = spec["containers"][0]
            self.assertEqual(container["command"][0], program)
            self.assertEqual(container["resources"]["limits"], {"cpu": "100m", "memory": "32Mi"})
            self.assertEqual(container["securityContext"]["capabilities"]["drop"], ["ALL"])

    def test_permission_denied_before_creation(self):
        call = Mock(side_effect=["yes", "yes", "no"])
        with self.assertRaisesRegex(RuntimeError, "Cannot delete"):
            smoke.run(call)
        self.assertEqual([c.args[0] for c in call.call_args_list], ["auth"] * 3)

    def test_unexpected_exit(self):
        for code, negative in [(1, False), (137, True), (0, True)]:
            cluster = Cluster([code])
            with self.assertRaisesRegex(RuntimeError, "expected"):
                smoke.exercise(cluster, negative)
            self.assertEqual(len(cluster.deleted), 1)

    def test_timeout(self):
        cluster = Cluster([None])
        with self.assertRaisesRegex(TimeoutError, "Pending"):
            smoke.exercise(cluster, negative=False, timeout=0)
        self.assertEqual(len(cluster.deleted), 1)

    def test_create_response_lost(self):
        cluster = Cluster([])

        def call(*args, **kwargs):
            result = cluster(*args, **kwargs)
            if args[0] == "create":
                raise TimeoutError("response lost")
            return result

        with self.assertRaisesRegex(TimeoutError, "response lost"):
            smoke.exercise(call, negative=False)
        self.assertEqual(len(cluster.deleted), 1)

    def test_foreign_pod(self):
        call = Mock(return_value='{"metadata":{}}')
        with self.assertRaisesRegex(RuntimeError, "ownership"):
            smoke.cleanup(call, "example")
        call.assert_called_once()

    def test_cleanup_failure(self):
        call = Mock(side_effect=["", json.dumps({"status": response(0)}), RuntimeError("offline")])
        with self.assertRaisesRegex(RuntimeError, "Cleanup unconfirmed"):
            smoke.exercise(call, negative=False)

    @patch.object(smoke.subprocess, "run")
    def test_context_and_namespace(self, invoke):
        invoke.return_value = Mock(returncode=1, stderr="forbidden")
        with self.assertRaisesRegex(RuntimeError, "forbidden"):
            smoke.client("lab", "demo")("auth", "can-i", "get", "pods")
        self.assertEqual(
            invoke.call_args.args[0][:5], ["kubectl", "--context", "lab", "--namespace", "demo"]
        )
