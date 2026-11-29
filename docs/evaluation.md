| ID | Scenario | Expected rules | Actual rules | Expected | Actual | Match |
|---|---|---|---|---|---|---|
| T1 | Routine Bayou Ridge announcement | — | — | 0 low | 0 low | yes |
| P1 | One-rule pressure case: urgency in subject and body only | C1 | C1 | 15 low | 15 low | yes |
| T2 | Urgent password verification request | C1, C3 | C1, C3 | 35 medium | 35 medium | yes |
| T3 | Lantern Trust claim with a sender mismatch, urgent account verification wording, and a documentation IP link | C1, C3, C5, U1, U2 | C1, C3, C5, U1, U2 | 70 high | 70 high | yes |
| T4 | Harmless bytes submitted as parking_map.pdf.exe | F2 | F2 | 30 medium | 30 medium | yes |
| T5 | Routine announcement with a plain PDF | — | — | 0 low | 0 low | yes |
| T6 | Urgent HTML message with a brand-looking hostname and a mismatched visible link domain | C1, L1, U5 | C1, L1, U5 | 45 medium | 45 medium | yes |
| T7 | Capped demo: pressure, bank identity mismatch, unusual payment, suspicious destination, misleading label, risky attachment name | C1, C5, C7, F2, L1, U1, U2 | C1, C5, C7, F2, L1, U1, U2 | 100 high | 100 high | yes |
| T8 | Controlled demo: pressure, a label mismatch between two ordinary reserved domains, and a harmless risky-name fixture | C1, F2, L1 | C1, F2, L1 | 60 high | 60 high | yes |
| T8-corrected | T8 with only the anchor destination corrected | C1, F2 | C1, F2 | 45 medium | 45 medium | yes |
| T9 | Exact hit on the fictional reputation list with an otherwise ordinary URL | R1 | R1 | 15 low | 15 low | yes |
| FP1 | Legitimate IT password-expiry notice (false-positive example) | C1, C3 | C1, C3 | 35 medium | 35 medium | yes |
| FN1 | Business-email-compromise opener with no indicators (false-negative example) | — | — | 0 low | 0 low | yes |
