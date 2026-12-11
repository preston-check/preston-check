# shellcheck shell=bash
###############################################################################
# tests/lib/test_rings_core.sh — the custody signing-chain checks measured against
# the core ring of the Security Rings Cookbook (chapter 9, "The core: a signing
# policy", written 2026-12-10).
#
# The cookbook names two separate failures that a signing policy has to prevent
# and says the first version of its own reference implementation prevented only
# one. In the record, approvers signed things they did not see; and an approval in
# a request "is only data the application assembled, so a subverted application
# can write that two people approved, name a device as hardware, and sign nothing".
# An independent review of the reference implementation found exactly that
# (finding 2: approvals were plain records with a self-declared device class).
# The defence is that an approval is a signature by an enrolled device over a
# digest the engine computes itself, and that a device class comes from the
# enrolment and never from the request.
#
# P-383 exists to find signing code that decides from fields the caller supplies.
# These tests pin that it recognises the cookbook's two failures and the request
# accessors real web frameworks use, and that it stays quiet when the class comes
# from an enrolment directory.
###############################################################################

echo "--- Security rings cookbook: core ring tests ---"

RC_CHECK="$(ls "$ROOT"/checks/383-*.sh | head -1)"

# rc_case <expect yes|no> <file name> <content> [<description>]
rc_case() {
  local d out; d="$(mktemp -d)"; mkdir -p "$d/svc"; printf '%s\n' "$3" > "$d/svc/$2"
  out="$(run_check_output "$RC_CHECK" "$d")"
  assert "P-383: ${4:-$2} -> flagged: $1" "$(printf '%s\n' "$out" | grep -c '^RESULT:WARN:P-383' | awk '{print ($1 > 0) ? "yes" : "no"}')" "$1"
  rm -rf "$d"
}

# --- the cookbook's second failure: a self-declared device class -------------------
rc_case yes approval.py 'def sign_if_ok(approval, tx):
    if approval.device_class == "hardware":
        return signer.sign(tx)' "a device class read from an approval object (Python attribute)"
rc_case yes approvals.py 'def sign_if_ok(approvals, tx):
    n = sum(1 for a in approvals if approval["device_class"] == "hardware")
    if n >= 2:
        return signer.sign(tx)' "a device class read from an approval record (Python key)"
rc_case yes approver.ts 'export async function h(approver: any, tx: Tx) { if (approver.deviceClass === "hardware") await wallet.signTransaction(tx); }' \
  "a device class read from an approver object (TypeScript)"
rc_case yes signer.go 'func h(signer Approver, tx Tx) { if signer.IsHardware { keys.Sign(tx) } }' "a hardware flag on the signer (Go)"
rc_case yes device.ts 'export function ok(device: any, tx: Tx) { if (device["hardware_backed"]) return signTransaction(tx); }' "a hardware-backed flag on a device record"

# --- the request accessors real frameworks use ------------------------------------
rc_case yes flask.py 'def h(req):
    if req.json.get("risk_score", 0) < 5:
        return signer.sign(req.json["tx"])' "Flask request.json.get(\"risk_score\")"
rc_case yes fastapi.py 'async def h(request):
    data = request.get_json()
    if request.get_json().get("approved"):
        return signer.sign(data["tx"])' "request.get_json().get(\"approved\")"
rc_case yes express.js 'async function h(req){ if (req.body.get("limit_override")) return signer.sign(req.body.tx); }' "req.body.get(\"limit_override\")"
rc_case yes django.py 'def h(request):
    if request.POST.get("kyc_passed"):
        return signer.sign(request.POST["tx"])' "request.POST.get(\"kyc_passed\")"

# --- the device class comes from the enrolment: not a finding --------------------
rc_case no enrolled.py 'def sign_if_ok(directory, approval, tx):
    device = directory.device(approval.device_id)
    if device.class_name == "hardware":
        return signer.sign(tx)' "the class is looked up in the enrolment directory"
rc_case no enrolled.go 'func h(dir Directory, a Approval, tx Tx) { if dir.Device(a.DeviceID).Class == Hardware { keys.Sign(tx) } }' "Go: the class is looked up in the enrolment directory"
rc_case no policy.py 'def sign_within_policy(policy, tx):
    if tx.value <= policy.limits.single:
        return signer.sign(tx)' "a limit read from the policy the application cannot write"
rc_case no config.ts 'export async function h(config: any, tx: Tx) { if (tx.value <= config.limit) await wallet.signTransaction(tx); }' "a limit read from configuration"
rc_case no nosign.py 'def describe(approval):
    return approval.device_class' "a device class read in a file that signs nothing"
