# The four contracts (step 1)

Code: `src/reflex/contracts.py`. Examples: `tests/fixtures/examples/`. Each checker returns a list of errors; an empty list means valid. All values are invented.

## 1. The proposal
`{id, kind, fields, reason, source, evidence, created}`. `kind` is from the closed list (`watch_address`, `rate_limit`, `decoy_path`, `path_match`, `header_match`); the product builds `watch_address`, `decoy_path` (counting; answering is made only by promotion, never proposed) and `rate_limit` (`count_by` is `address`, `ja4_path` or `ja3_path`). `fields` are exact per kind; no patterns, no regular expressions. `reason` is 1 to 240 characters of text, written by a heuristic (or later a model) and always treated as untrusted. `source` is `{type: heuristic|model, name}`. `evidence` is 1 to 5 rows `{table, key}` naming rows of the summary; the validator looks the rows up itself and trusts no count in the proposal.

## 2. The ledger record
One DynamoDB item per fact: `pk` = proposal id; `sk` = `STATE` (current) or `EVENT#<time>#<n>` (history). Fields: `state` (proposed, validated, cleared, rejected, shadow, scored, discarded, drift_stopped, apply_failed, waiting, promoted, expired, rolled_back), `kind`, `actor {type, name}`, `proposal_hash`, `hash_before`, `hash_after`, `snapshot_key`, `updated`, `detail`, `score`. `promoted` rows carry `promoted_at` and `expires_at` (a time or `never`).

## 3. The first-seen record
`pk` = source (instance id, or ENI id); `sk` = `<destination>|<port>`; `first_seen`, `last_seen`, `count`, `ttl` (epoch seconds, 90 days after last seen). A reserved row `pk=__meta__`, `sk=learning_start` holds when learning began.

## 4. The policy document
One JSON document in Parameter Store, read-only to the agent. Unknown keys are refused. Mode is `observe` (default), `enforce` or `halted`; nothing is promoted in `observe` (the default) or `halted`. `model` is `off` (default), `one_agent` (level 1, needs the install parameter `ModelId` too) or `graph` (not built; runs as level 0). More sections: `autonomy` (what the agent may do alone), `decoy_response` (`not_found` or `inert_page`), `breaker`, `model_limits`; `expiry` values are a positive number or `"never"`; `caps` include `blocks_per_hour`, `blocks_total`, `pattern_rules_per_day`, `pattern_rules_total`. Lists: `never_block`, `known_good`, `proxy_list`, `protected_paths`, `decoy_paths {suggested, confirmed}`; numbers: thresholds, caps, shadow periods, scoring pass marks, expiry, first-seen settings.
