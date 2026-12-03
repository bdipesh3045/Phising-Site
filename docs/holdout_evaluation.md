# Held-out evaluation

40 samples, flagged when score ≥ 30 (medium or high).

## Confusion matrix

| | Flagged | Not flagged |
|---|---|---|
| **Phishing** | 11 (TP) | 9 (FN) |
| **Legitimate** | 0 (FP) | 20 (TN) |

## Metrics

| Metric | Value |
|---|---|
| Precision | 100% |
| Recall (detection rate) | 55% |
| F1 | 71% |
| Accuracy | 78% |
| False-positive rate | 0% |

## Per sample

| ID | Label | Theme | Score | Band | Rules | Outcome |
|---|---|---|---|---|---|---|
| H-P01 | phish | Credential harvest (cloud storage) | 50 | medium | C5, L2, U5 | TP |
| H-P02 | phish | Package delivery fee | 35 | medium | C5, U1, U2 | TP |
| H-P03 | phish | Bank account locked | 70 | high | C1, C2, C3, C5, U5 | TP |
| H-P04 | phish | CEO gift-card fraud | 15 | low | C7 | **FN** |
| H-P05 | phish | Fake invoice with attachment | 30 | medium | F2 | TP |
| H-P06 | phish | Tax refund | 40 | medium | C4, C5 | TP |
| H-P07 | phish | Streaming payment failed | 65 | high | C2, C5, L1, L2, U5 | TP |
| H-P08 | phish | IT helpdesk mailbox upgrade | 20 | low | C3, U1 | **FN** |
| H-P09 | phish | Vendor bank-detail change (BEC) | 20 | low | C6 | **FN** |
| H-P10 | phish | Prize / lottery | 15 | low | U8 | **FN** |
| H-P11 | phish | Social media copyright strike | 50 | medium | C1, C2, C5, U5 | TP |
| H-P12 | phish | E-signature lure | 20 | low | C5 | **FN** |
| H-P13 | phish | Crypto wallet verification | 50 | medium | C1, C5, U5 | TP |
| H-P14 | phish | Payroll direct-deposit change | 35 | medium | C1, C4 | TP |
| H-P15 | phish | Voicemail with HTML attachment | 0 | low | — | **FN** |
| H-P16 | phish | QR-code MFA reset (quishing) | 0 | low | — | **FN** |
| H-P17 | phish | Shared file, plain wording | 0 | low | — | **FN** |
| H-P18 | phish | Account verification via HTML hidden text | 35 | medium | BULK, C5, U5 | TP |
| H-P19 | phish | Fake security alert, Google | 35 | medium | C5, U5 | TP |
| H-P20 | phish | Conversational BEC opener | 0 | low | — | **FN** |
| H-L01 | legit | Course announcement | 0 | low | — | TN |
| H-L02 | legit | Order shipped | 0 | low | — | TN |
| H-L03 | legit | User-requested password reset | 15 | low | C1 | TN |
| H-L04 | legit | Newsletter | 0 | low | BULK | TN |
| H-L05 | legit | Meeting invite | 0 | low | — | TN |
| H-L06 | legit | Bank statement ready | 0 | low | — | TN |
| H-L07 | legit | Receipt | 0 | low | — | TN |
| H-L08 | legit | Library due-date reminder | 0 | low | — | TN |
| H-L09 | legit | Real IT maintenance notice | 0 | low | — | TN |
| H-L10 | legit | Friend sharing photos | 0 | low | — | TN |
| H-L11 | legit | Two-factor code the user requested | 0 | low | — | TN |
| H-L12 | legit | Invoice from known vendor | 0 | low | — | TN |
| H-L13 | legit | Club event | 0 | low | — | TN |
| H-L14 | legit | Delivery notice from real carrier | 0 | low | — | TN |
| H-L15 | legit | Registration deadline | 0 | low | — | TN |
| H-L16 | legit | Coworker document link | 0 | low | — | TN |
| H-L17 | legit | Subscription renewal | 0 | low | — | TN |
| H-L18 | legit | Parent email | 0 | low | — | TN |
| H-L19 | legit | Job application confirmation | 0 | low | — | TN |
| H-L20 | legit | Account security notice (legit) | 0 | low | — | TN |

## Errors to analyze

- H-P04 (phish, CEO gift-card fraud): score 15, rules C7
- H-P08 (phish, IT helpdesk mailbox upgrade): score 20, rules C3, U1
- H-P09 (phish, Vendor bank-detail change (BEC)): score 20, rules C6
- H-P10 (phish, Prize / lottery): score 15, rules U8
- H-P12 (phish, E-signature lure): score 20, rules C5
- H-P15 (phish, Voicemail with HTML attachment): score 0, rules none
- H-P16 (phish, QR-code MFA reset (quishing)): score 0, rules none
- H-P17 (phish, Shared file, plain wording): score 0, rules none
- H-P20 (phish, Conversational BEC opener): score 0, rules none
