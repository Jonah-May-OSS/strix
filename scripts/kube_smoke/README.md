# Kubernetes lifecycle smoke test

This independent Python 3.12+ check uses kubectl and the standard library. It has no application dependencies.

Run the offline suite from the repository root with `python -m unittest scripts.kube_smoke.test_smoke`.

For a live check, select an existing disposable namespace and an explicit kubeconfig context. For example, run `python scripts/kube_smoke/smoke.py --context lab --namespace smoke-test`. The caller needs get, create and delete on pods there. No roles or namespaces are created.

The check runs a pinned BusyBox image twice. Echo must exit 0 and false must exit 1. Each pod has a 60-second active deadline, 100m CPU and 32 MiB memory limits, no service account token, and a read-only root filesystem. The script checks exit status, requests deletion and polls for disappearance. An expected Failed pod may briefly appear in monitoring.

A nonzero script exit means the check failed or cleanup could not be confirmed. If interrupted, inspect the printed pod name and matching smoke-run label in the selected namespace. The active deadline stops execution but does not delete pod records. Offline tests simulate the API and do not establish cluster connectivity or admission policy compatibility.
