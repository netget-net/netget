| request | mode | calls | clean | tolerated | invalid fields | unknown action | unparseable | malformed | undeclared keys | mean tokens | mean s/call | tokens/s | right answer |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `branch.req.json` | plain | 40 | 0 | 40 | 0 | 0 | 0 | 0 (0.0%) | 0 | 168 | 6.95 | 24 | 35/40 |
| `branch.req.json` | schema | 40 | 40 | 0 | 0 | 0 | 0 | 0 (0.0%) | 0 | 88 | 3.54 | 25 | 34/40 |
| `login-branch.req.json` | plain | 40 | 0 | 39 | 0 | 1 | 0 | 1 (2.5%) | 0 | 88 | 3.40 | 27 | 40/40 |
| `login-branch.req.json` | schema | 40 | 40 | 0 | 0 | 0 | 0 | 0 (0.0%) | 0 | 16 | 0.66 | 28 | 40/40 |
| `login-people-branch.req.json` | plain | 40 | 0 | 40 | 0 | 0 | 0 | 0 (0.0%) | 0 | 83 | 3.32 | 25 | 40/40 |
| `login-people-branch.req.json` | schema | 40 | 40 | 0 | 0 | 0 | 0 | 0 (0.0%) | 0 | 17 | 0.70 | 27 | 40/40 |
| `ALL` | plain | 120 | 0 | 119 | 0 | 1 | 0 | 1 (0.8%) | 0 | 113 | 4.56 | 25 | 115/120 |
| `ALL` | schema | 120 | 120 | 0 | 0 | 0 | 0 | 0 (0.0%) | 0 | 40 | 1.64 | 26 | 114/120 |

login-branch.req.json seed 18 plain unknown_action: bolt_schema_init
    ```json {   "actions": [     {       "type": "accept_bolt_login"     },     {       "type": "bolt_schema_init",       "procedure": "movie",       "name": "Movie",       "labels": ["Movie"],       "pro
