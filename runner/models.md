# Working models (OmniRoute)

Only models that passed the dashboard "Test all models" check (green check) are listed here.
Failed (red) models are left out on purpose.

Last updated: 2026-10-20

## Anthropic and Google via agy/ (check the billing type before relying on them)

| Model ID | Family | Name in dashboard | Notes |
|---|---|---|---|
| agy/claude-opus-4-6-thinking | Claude | Claude Opus 4.6 (Thinking) | Strongest Claude option here. |
| agy/claude-sonnet-4-6 | Claude | Claude Sonnet 4.6 (Thinking) | Faster Claude option. |
| agy/gemini-3.1-flash-lite | Gemini | Gemini 3.1 Flash Lite | Cheap, quick triage. |
| agy/gpt-oss-120b-medium | GPT-OSS | GPT-OSS 120B (Medium) | Open-weight second opinion. |

## OpenRouter free pool (openrouter/)

| Model ID | Notes |
|---|---|
| openrouter/minimax/minimax-m3.1-flash:free | Shows a 1,000,000 token context badge |
| openrouter/nvidia/nemotron-3.5-super-v1:free | |
| openrouter/dots-studio/dots-3-note-preview:free | |
| openrouter/liquid/lfm-2.5-2.6b:free | Small model, fast triage |
| openrouter/nvidia/nemotron-3.5-lightning:free | |
| openrouter/poolside/laguna-s-2.1:free | |
| openrouter/cohere/north-mini-code:free | Code-focused |
| openrouter/nvidia/nemotron-3.5-content-safety:free | Safety classifier, not for solving |
| openrouter/nvidia/nemotron-3-ultra-550b-a55b:free | Large model |
| openrouter/nvidia/nemotron-3-nano-omni-30b-a3b-reasoning:free | Reasoning model |
| openrouter/openrouter/free | Router-chosen free model |

## NVIDIA route (nvidia/)

| Model ID | Notes |
|---|---|
| nvidia/google/gemma-4-31b-it | Gemma 4 31B instruct |

## Free-AI route (free-ai/)

| Model ID | Notes |
|---|---|
| free-ai/qwen7b | |
| free-ai/qwen-coder | Code-focused |
| free-ai/qwen3-coder | Code-focused |
| free-ai/deepseek-r1 | Reasoning |
| free-ai/deepseek-r1-7b | Smaller reasoning model |
| free-ai/mistral | |
| free-ai/qwen3-8b | |

## Not yet confirmed
- free-ai/dots-studio/dots-3-note-preview:free and free-ai/liquid/lfm-2.5-2.6b:free were cut off in the screenshot. Check them before adding.

## Open items
- Confirm which agy/ routes use your own API key and which use a subscription login (ToS check).
- Check the OmniRoute quota view before the hackathon. Free pools rate-limit.
- Re-test after OmniRoute updates, since green checks can change.
