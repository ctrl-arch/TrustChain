# TRUSTCHAIN — FINAL MASTER IMPLEMENTATION PLAN (LOCKED)

---

# 0. CORE PRINCIPLE (NON-NEGOTIABLE)

System flow MUST be:

scan → dependencies → vulnerabilities → risk → graph → UI

NO deviation allowed.

Frontend = visualization only
Backend = ALL logic

---

# 1. DO NOT BREAK EXISTING SYSTEM

Preserve:

* repository scanning
* dependency extraction (pip, npm, maven)
* vulnerability ingestion (CVSS, EPSS, KEV)
* current UI layout

Only extend and fix.

---

# 2. APPLICATION FLOW (MANDATORY)

---

## STEP 1 — APPLICATION CONTEXT (NEW ENTRY POINT)

User MUST start here.

### Inputs:

#### Application Type (multi-select)

* Financial System
* Healthcare
* SaaS
* Internal Tool
* Marketplace
* Identity and Authentication
* AI/ML System
* Critical Infrastructure

#### Exposure (single select)

* Internal
* Customer Facing
* Public API
* Internet Facing

#### Data Sensitivity (multi-select)

* PII
* Financial Data
* Credentials

---

## STEP 2 — CONFIGURE REPOSITORY

Fields:

* repo_url
* is_private (boolean)
* access_token (if private)

Button:
→ **Scan Repository**

---

## STEP 3 — SCAN EXECUTION

Flow:

Context → Repo Config → Scan → Results

---

# 3. BACKEND PIPELINE

---

## 3.1 DEPENDENCY RESOLUTION (KEEP)

Extract:

* direct dependencies
* full transitive dependencies

Tools:

* Python: pipdeptree
* Node: npm ls
* Java: mvn dependency:tree

---

## 3.2 PROVENANCE ENGINE (FULL FIX)

For EACH dependency compute:

```json
{
  "is_direct": true,
  "introduced_by": ["parent_package"],
  "dependency_paths": [
    ["root", "A", "B", "target"]
  ],
  "manifest_file": "requirements.txt",
  "manifest_line": 12
}
```

Rules:

* support multiple parents
* store ALL paths
* correct direct vs transitive
* no missing edges

---

## 3.3 VULNERABILITY ENRICHMENT

For each dependency:

* CVSS (0–10 → normalize to 0–1)
* EPSS (0–1)
* KEV (0 or 1)
* Exploit Maturity:

  * none = 1
  * poc = 3
  * weaponized = 4

---

## 3.4 REACHABILITY ENGINE (MANDATORY)

---

### Implementation:

* static import analysis
* map dependency → files using it

Output:

```json
{
  "reachable": true,
  "usage": [
    {"file": "app.py", "line": 45}
  ]
}
```

Rules:

* true if used
* false if unused
* unknown if detection fails

---

# 4. RISK MODEL (FINAL — LOCKED)

---

## 4.1 FACTOR SCORES

* KEV = 5
* EPSS = 4
* Reachability = 4
* Graph Impact = 3
* Exploit Maturity = 3
* CVSS = 2

Total = 21

---

## 4.2 WEIGHTS

* KEV = 5/21 ≈ 0.24
* EPSS = 4/21 ≈ 0.19
* Reachability = 4/21 ≈ 0.19
* Graph Impact = 3/21 ≈ 0.14
* Exploit Maturity = 3/21 ≈ 0.14
* CVSS = 2/21 ≈ 0.10

---

## 4.3 FACTOR DEFINITIONS

* KEV = 1 if exploited else 0
* EPSS = probability
* Reachability = 1 if reachable else 0
* Graph Impact = downstream influence
* Exploit Maturity = mapped score
* CVSS = normalized score

---

## 4.4 TECHNICAL RISK

```text
Technical Risk =
0.24×KEV +
0.19×EPSS +
0.19×Reachability +
0.14×GraphImpact +
0.14×ExploitMaturity +
0.10×CVSS
```

---

# 5. GRAPH IMPACT CALCULATION

```text
GraphImpact =
normalized(
  0.5 × downstream_count +
  0.3 × centrality +
  0.2 × depth
)
```

---

# 6. ECOSYSTEM MODIFIER

```text
EM = 1 + (MH + SI + SV)/30
```

Range: 1.0 → 1.5

---

# 7. CONTEXT ENGINE (FULLY DEFINED)

---

## 7.1 MULTIPLIERS

### Exposure

* Internal = 1.0
* Customer Facing = 1.2
* Public API = 1.3
* Internet Facing = 1.5

---

### Data Sensitivity

* None = 1.0
* PII = 1.2
* Financial = 1.3
* Credentials = 1.4

Use MAX if multiple selected.

---

### Application Type

* Internal Tool = 1.0
* SaaS = 1.1
* Marketplace = 1.2
* AI/ML = 1.2
* Financial = 1.4
* Healthcare = 1.4
* Critical Infra = 1.5
* Identity/Auth = 1.5

Use MAX if multiple selected.

---

## 7.2 FINAL CONTEXT

```text
ContextRaw = Exposure × DataSensitivity × AppType
Context = min(1.5, ContextRaw)
```

---

# 8. FINAL RISK

```text
Final Risk = Technical Risk × EM × Context
```

---

# 9. EXPLANATION ENGINE

For each dependency:

```text
High risk because:
- KEV exploited
- EPSS = X%
- Reachable in code (file references)
- Introduced via dependency path
- High graph impact
- Context increased risk (X multiplier)
```

---

# 10. FRONTEND FIXES

---

## 10.1 TOOLTIP FIX

Use key-based mapping (NOT index-based)

---

## 10.2 DEPENDENCY DETAIL PAGE

Add:

### Provenance

* full path
* manifest file + line

### Reachability

* usage locations

### Risk Breakdown

* factor contributions

---

## 10.3 GRAPH

Enhance existing graph:

* full dependency rendering
* highlight vulnerable nodes
* highlight high-risk nodes
* click → show path to root

---

# 11. DATA CONSISTENCY RULE

```text
Graph = Table = Provenance = Risk
```

Violation NOT allowed.

---

# 12. VALIDATION (MANDATORY)

Agent MUST verify:

* repo scan works
* dependencies correct
* vulnerabilities correct
* risk model applied correctly
* reachability present
* provenance paths correct
* graph matches backend data
* UI shows correct values
* no tooltip mismatch

---

# 13. FAILURE CONDITIONS

System is INVALID if:

* old risk model used
* reachability missing
* provenance incomplete
* graph incomplete
* context not applied
* mismatched UI data

---

# 14. FINAL REQUIREMENT

System must:

* scan real repository
* compute accurate risk
* show real dependency paths
* detect reachability
* provide explainability
* render complete graph
* behave like a commercial-grade security tool
* No em dashes anywhere in the tool
---

NO PARTIAL IMPLEMENTATION.
