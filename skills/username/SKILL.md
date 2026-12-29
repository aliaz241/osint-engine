---
name: username
description: Public username footprint via Maigret profile parsing, Sherlock cross-check. Trigger: username intent.
---
# Username skill (public OSINT)
- Maigret primary: parse public profiles (name, bio, links, linked usernames).
- Sherlock cross-check: merge, dedup by URL, report only new accounts.
- Same name != same person. Every account is a fact with source+confidence; identity link is inference.
- Linked usernames/emails/domains are clues -> planner spawns new intents (depth/budget guarded).
