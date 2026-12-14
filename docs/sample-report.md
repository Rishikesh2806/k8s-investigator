# Sample report (real run, unedited)

This is the complete, unedited output of one real investigation. It is included so readers can compare the abridged preview in the README with what the agent actually produces.

| | |
|---|---|
| Date | 2026-12-14 |
| Where it ran | Agent and MCP server as pods in minikube, agent using its own ServiceAccount token ([in-cluster setup](../deployment/k8s/in-cluster/)) |
| Model | `gemini-3.5-flash-lite` (Google AI Studio free tier) |
| End-to-end time | 35 s |
| Tokens | 34,472 |
| Tool calls | `kubectl_get` ×2, `get_pod_events`, `get_deployment_history` (all read-only) |
| Setup | `deployment/nginx-broken` in `default`, deliberately created with a non-existent image tag |

**Question:** "The nginx-broken deployment in the default namespace is not coming up. Investigate."

The cluster was not changed: the fix below is only a suggestion for a human to review. Pod names, IPs and ages are from a local minikube cluster.

---

# Kubernetes Incident Investigation Report

## Summary & Severity
- **Severity**: `high`
- **Evidence Sufficiency**: `sufficient`
- **Summary**: The nginx-broken deployment in the default namespace is failing to come up because it is configured with a non-existent container image tag (nginx:doesnotexist-1.0), resulting in an ImagePullBackOff state and 0/1 ready replicas.

## Affected Resources
- `deployment/nginx-broken`
- `pod/nginx-broken-fcc6d54c5-lfn2z`

## Root Cause Analysis
### Primary Root Cause: Invalid Container Image Tag (Confidence: `high`)
The deployment template specifies the image 'nginx:doesnotexist-1.0' which does not exist in the container registry. Consequently, the kubelet is unable to pull the image and the pod is stuck in ImagePullBackOff status.
- **Supporting Evidence IDs**: `E1`, `E2`, `E3`

## Timeline of Events
| Timestamp | Source | Event | Evidence |
|---|---|---|---|
| `2026-12-12T20:29:03Z` | `kubectl rollout history deployment/nginx-broken -n default` | Deployment revision 1 created. | `E4` |
| `2026-12-14T10:32:13Z` | `kubectl get events -n default --field-selector involvedObject.kind=Pod,involvedObject.name=nginx-broken-fcc6d54c5-lfn2z` | Pod began experiencing back-off pulling image nginx:doesnotexist-1.0 | `E3` |
| `2026-12-14T16:17:16Z` | `kubectl get events -n default --field-selector involvedObject.kind=Pod,involvedObject.name=nginx-broken-fcc6d54c5-lfn2z` | Pod encountered repeated Failed Error: ImagePullBackOff | `E3` |

## Supporting Evidence
- **[E1]** `deployment/nginx-broken` — source: `kubectl get deployment nginx-broken -n default -o wide` | time: `unknown`
  - Relevance: Shows the deployment is configured with a non-existent image (nginx:doesnotexist-1.0) and 0/1 ready replicas.
  - Verbatim quote: `NAME           READY   UP-TO-DATE   AVAILABLE   AGE   CONTAINERS   IMAGES                   SELECTOR
nginx-broken   0/1     1            0           43h   nginx        nginx:doesnotexist-1.0   app=nginx-broken`
- **[E2]** `pod/nginx-broken-fcc6d54c5-lfn2z` — source: `kubectl get pods -n default -l app=nginx-broken -o wide` | time: `unknown`
  - Relevance: Shows the backing pod is failing with ImagePullBackOff status.
  - Verbatim quote: `NAME                           READY   STATUS             RESTARTS   AGE   IP           NODE       NOMINATED NODE   READINESS GATES
nginx-broken-fcc6d54c5-lfn2z   0/1     ImagePullBackOff   0          43h   10.244.0.5   minikube   <none>           <none>`
- **[E3]** `pod/nginx-broken-fcc6d54c5-lfn2z` — source: `kubectl get events -n default --field-selector involvedObject.kind=Pod,involvedObject.name=nginx-broken-fcc6d54c5-lfn2z --sort-by=.metadata.creationTimestamp -o custom-columns=FIRST_SEEN:.metadata.creationTimestamp,LAST_SEEN:.lastTimestamp,COUNT:.count,TYPE:.type,REASON:.reason,MESSAGE:.message` | time: `2026-12-14T10:32:13Z`
  - Relevance: Confirms the pod failed to pull the non-existent container image, resulting in ImagePullBackOff.
  - Verbatim quote: `2026-12-14T10:32:13Z   2026-12-14T16:17:01Z   1517    Normal    BackOff   Back-off pulling image "nginx:doesnotexist-1.0"
2026-12-14T10:32:14Z   2026-12-14T16:17:16Z   1518    Warning   Failed    Error: ImagePullBackOff`
- **[E4]** `deployment/nginx-broken` — source: `kubectl rollout history deployment/nginx-broken -n default` | time: `2026-12-12T20:29:03Z`
  - Relevance: Shows the deployment rollout history and current revision using the invalid image.
  - Verbatim quote: `REVISION  CHANGE-CAUSE
1         <none>`

## Recommended Remediation & Next Checks
- **[immediate]** Update the deployment image to a valid tag.
  - Fix (changes the cluster; review before running): `kubectl set image deployment/nginx-broken nginx=nginx:alpine -n default`
  - Verify: `kubectl rollout status deployment/nginx-broken -n default`
- **[preventive]** Implement CI/CD image tag validation gates to prevent deployment of non-existent container images.
  - Verify: `kubectl get deployment nginx-broken -n default -o jsonpath='{.spec.template.spec.containers[0].image}'`
