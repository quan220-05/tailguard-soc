# TailGuard-SOC Phase 2 Fine-Tuning Schema (`Gemma 4 12B` QLoRA)

This document locks the 1:1 input/output contract shared between:
- **Phase 1 (`tailguard.ai.prompts` + `tailguard.ai.parser` + `tailguard.ai.client`)**: Live inference via LM Studio (`gemma-4-12b-qat-quantv3`).
- **Phase 2 (Unsloth 4-bit QLoRA on RTX 5070 12GB)**: Supervised fine-tuning dataset (`dataset.jsonl`) and Base vs. Fine-tuned evaluation benchmark.

## JSONL Training Format (Chat / Messages)

Each line in `train.jsonl` / `eval.jsonl` follows the standard `messages` format compatible with Unsloth's Gemma 4 chat template:

```json
{
  "messages": [
    {"role": "system", "content": "<exact SYSTEM_PROMPT from tailguard.ai.prompts>"},
    {"role": "user", "content": "<output of build_user_prompt(ticket) with UNTRUSTED_RAW_TELEMETRY>"},
    {"role": "assistant", "content": "{\"summary_vi\": \"...\", \"log_explanation_vi\": \"...\", \"risk_assessment_vi\": \"...\", \"recommended_actions\": [\"...\", \"...\"]}"}
  ]
}
```

## Output JSON Contract (`AiTriageResult` in `tailguard.common.schemas`)

| Field | Type | Requirement |
| :--- | :--- | :--- |
| `summary_vi` | `string` | 1–2 concise Vietnamese sentences summarizing **who did what, where, and why it matters**. |
| `log_explanation_vi` | `string` | Clear Vietnamese decoding of raw telemetry (`auditd` hex `proctitle`, `uid`/`euid`, Windows Event IDs, `ss` bindings, `conntrack` flows). |
| `risk_assessment_vi` | `string` | True Positive vs. False Positive likelihood and MITRE ATT&CK mapping grounded strictly in the telemetry. |
| `recommended_actions` | `list[string]` | 2–4 safe, concrete verification and containment steps in Vietnamese (Human-in-the-loop). |
