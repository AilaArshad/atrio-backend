# AI / Cloud Provider Shortlist (S1-9)

Shortlist and evaluation plan for the providers Atrio will need beyond
Sprint 1 (AI store generation, voice, search, hosting, media). This is
a **spike plan, not a commitment**: no provider is selected, no account
is created, and no card is attached by this document.

> **December 2026 note:** free tiers, model catalogues, and terms in
> this space change monthly. Every candidate below must be re-verified
> (pricing page + terms) at spike time; nothing here asserts a current
> price or quota. Standing team rules apply throughout: free-quota
> only until the team decides otherwise, test data only on free tiers,
> and no real merchant/shopper data or secrets sent to any provider
> before its privacy terms pass the checks below.

## Selection criteria (apply to every category)

1. **Free-first**: a genuinely usable free tier or self-hostable open
   option for development and the university demo; paid is a later,
   explicit team decision with the cost written down first.
2. **Privacy / no-training**: provider terms must state that submitted
   data is not used to train models (or training is off by default /
   opt-out-able on the tier we would use), with stated retention and
   deletion. If the free tier trains on inputs, it is test-data-only
   forever, and that limit is recorded next to the candidate.
3. **Data location & deletion**: where data is processed/stored, how to
   delete it, and whether a DPA exists. Merchant product data is their
   business data; treat it accordingly.
4. **Fit for Pakistan-based merchants**: latency from Pakistan, Urdu /
   Roman Urdu quality where language matters, and whether signup/payment
   works from Pakistan without workarounds.
5. **Exit cost**: standard APIs/formats (OpenAI-compatible chat API,
   S3-compatible storage, plain Postgres vectors) so swapping providers
   is a config change, mirroring the mail interface pattern
   (`docs/mail.md`). No provider SDK lock-in in business logic.
6. **Limits honesty**: rate limits, quota resets, and what happens when
   the free quota runs out (hard stop vs surprise bill). Prefer hard
   stops; never enable auto-billing during spikes.

## Candidates by category

Names are starting points for the spike, in no ranked order. "Self-host"
means an open model/tool we run ourselves (no data leaves our infra,
but we pay in compute and maintenance).

### LLM (store copy, product descriptions, chat)

- Google Gemini via AI Studio / Vertex AI
- Groq (hosted open models, OpenAI-compatible API)
- OpenRouter (aggregator; free-model routes)
- Cloudflare Workers AI
- Mistral (La Plateforme)
- Hugging Face Inference Providers
- Self-host: Ollama / llama.cpp with an open-weight model

Spike checks: Urdu/Roman Urdu output quality on realistic merchant
prompts, structured-output (JSON) reliability for store generation,
context limits, no-training terms per tier.

### Speech-to-text (voice product entry for non-technical merchants)

- Self-host: Whisper / faster-whisper (open model, our infra)
- Groq (hosted Whisper)
- Deepgram, AssemblyAI
- Google Cloud Speech-to-Text, Azure AI Speech

Spike checks: Urdu + Roman Urdu + English code-switching accuracy on
recorded test clips (team voices, test data), latency, per-minute cost
after free quota.

### Text-to-speech (voice replies / product narration)

- Self-host: Piper, Kokoro (open models)
- Google Cloud Text-to-Speech, Azure AI Speech
- ElevenLabs (quality benchmark; check free-tier training/licensing)

Spike checks: Urdu voice availability and naturalness, commercial-use
licence on the free tier, latency.

### Vector search (semantic product search / recommendations)

- pgvector on Postgres (if/when a Postgres instance exists)
- MongoDB Atlas Vector Search (we already run MongoDB)
- Qdrant (self-host or cloud), Chroma (self-host)
- Pinecone (managed)

Spike checks: embedding model choice matters more than the store —
evaluate embeddings (multilingual, Urdu) separately; index size and
query latency at demo scale; backup/export story.

### Hosting (backend, AI service, frontend)

- Render, Railway, Fly.io (container/app platforms)
- Cloudflare (Workers/Pages; check Node/Express fit)
- Vercel (frontend)
- Oracle Cloud free tier / a small VPS (Hetzner-class) as the
  self-managed fallback — paid, so it needs the explicit team decision

Spike checks: cold starts, free-tier sleep behaviour, region latency
from Pakistan, how secrets/env are managed, deploy from GitHub.

### Images & media (product photos, generated banners)

- Storage/CDN: Cloudflare R2 (S3-compatible) + Images, Cloudinary,
  Supabase Storage
- Image generation: Cloudflare Workers AI image models, Hugging Face
  Inference, self-hosted Stable Diffusion-class model

Spike checks: upload/transform pipeline (resize, WebP), egress costs,
content-moderation responsibility for generated images, licence for
commercial use of generated output.

## Spike plan (per category, timeboxed)

1. **Verify (30 min)**: re-check the candidate's current free tier,
   limits, and privacy/no-training terms; record date + links in the
   decision log below. Drop candidates that fail criteria 1–2 outright.
2. **Build the smallest real test (half day max)**: one script/endpoint
   behind an interface like `mail.service.js`, using test data only —
   e.g. generate one product description in Roman Urdu, transcribe one
   30-second clip, embed + search 100 fake products.
3. **Score** against the rubric: quality on our test cases, latency,
   free-quota headroom, privacy terms, exit cost. Numbers, not vibes.
4. **Decide as a team**: pick a primary and a fallback per category,
   record the decision + date + verified terms below, and only then
   create accounts. A paid tier is a separate explicit decision.
5. **Re-verify before real data**: before any real merchant data touches
   a chosen provider, re-read its then-current terms; free tiers that
   train on inputs stay test-data-only.

Suggested order: LLM first (core of AI store generation), then image
storage (needed by products), hosting (needed to demo), STT/TTS and
vector search when their features are scheduled.

## Decision log (fill in during spikes; empty = undecided)

| Category       | Primary | Fallback | Terms verified (date) | No-training confirmed? | Decided by/date |
| -------------- | ------- | -------- | --------------------- | ---------------------- | --------------- |
| LLM            | —       | —        | —                     | —                      | —               |
| Speech-to-text | —       | —        | —                     | —                      | —               |
| Text-to-speech | —       | —        | —                     | —                      | —               |
| Vector search  | —       | —        | —                     | —                      | —               |
| Hosting        | —       | —        | —                     | —                      | —               |
| Images/media   | —       | —        | —                     | —                      | —               |
