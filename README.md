# Agent Black Box (ABB)

**Investigate AI-agent actions with causal graphs.**

Agent Black Box is an AI-agent security forensics platform focused on understanding agent and Model Context Protocol (MCP) tool activity, suspicious actions, and the sequence of events around an incident.

**Current status:** Hosted, invite-only **Closed Beta V1** using **synthetic demonstration data**. The beta is **observation-only**. It does **not** intercept or block actions, stop financial transactions, or provide automated containment.

## Product walkthrough (synthetic demonstration)

The media below comes from **one previously shared, real ABB V1 dashboard screenshot** showing synthetic demonstration data. The graph and incident images are **detail crops of that same screen**, not separate recordings or new product features.

![ABB Closed Beta V1 synthetic investigation overview](docs/media/abb-overview-synthetic.jpg)

| Causal graph detail | Incident investigation detail |
| --- | --- |
| ![Causal graph detail crop from the same synthetic ABB overview](docs/media/abb-causal-graph-crop.jpg) | ![Incident detail crop from the same synthetic ABB overview](docs/media/abb-incident-detail-crop.jpg) |\n\n**Authority mismatch indicator (same synthetic screen):**\n\n![Authority mismatch detail crop from the same ABB synthetic overview](docs/media/abb-authority-mismatch-crop.jpg)

### Short video preview

**[Watch the 28-second ABB V1 screenshot tour](docs/media/abb-v1-screenshot-tour.mp4)**

This **silent, screenshot-based tour is not a live application recording**. It is intended as a quick visual orientation. For an interactive technical walkthrough, [request access to the invite-only synthetic demo](https://abbxai.com) or contact **contact@abbxai.com**.

**Current limitations:** The media does not demonstrate threat prevention, live customer incident handling, action blocking, containment, or a production customer deployment. V2 runtime guardrails are planned, not shipped.

## Why we are building it

As AI agents gain access to tools, APIs, and data, security teams need a clearer way to investigate unexpected tool calls and permission-related activity. ABB explores how to connect tool events, identities, resources, detections, and incidents into a causal investigation view.

## What the beta demonstrates

- AI-agent and MCP tool activity visibility within a controlled demonstration.
- Correlation of synthetic events and provisional suspicious-behavior detections.
- Causal graphs to help reconstruct the sequence of agent and tool actions.
- Incident and evidence views intended to support investigation.
- Investigation of authorization or authority mismatches in synthetic scenarios.

The current demonstration is **not** evidence of protection against live attacks or suitability for real customer-sensitive data.

## Request a technical demo

We are looking for AI-agent developers, MCP builders, and security engineers willing to give practical feedback on a **synthetic-data demonstration**.

- Website: **https://abbxai.com**
- Beta/demo enquiries: **contact@abbxai.com**

Access to the hosted beta is granted individually; **this repository does not provide unrestricted access**. Do not submit live credentials, sensitive incident data, or production customer records.

## What is public in this repository?

This is a **documentation and community-feedback showcase**, not a source-code release. It contains public product information and demo/evaluation guidance only. It does **not** include ABB's proprietary detection engine, production configuration, infrastructure, secrets, or a runnable software distribution.

**No open-source license is granted for ABB software by this repository.** Please do not assume that a public GitHub repository makes the proprietary application open source.

## Roadmap (not shipped)

We are exploring an optional **Runtime Guardrails V2** direction, including evaluated interception policies and human approval controls. These are proposed features only, subject to architecture review, testing, and separate release decisions. **Closed Beta V1 does not enforce blocking.**

## Give feedback

Useful questions include:

1. Which AI-agent or MCP tool actions are hardest for you to investigate?
2. What evidence would help explain an unexpected action?
3. Are causal graphs useful during incident triage?
4. What would you need before testing a security tool in your environment?

See [Demo and evaluation guide](docs/EVALUATION.md). For suspected vulnerabilities, read [Security policy](SECURITY.md) rather than opening a public issue.
