# Pricing benchmark (market research, 2026-11-07)

Purpose: give the operator evidence to set **their own** plan prices in `art_sim.billing`
(the code ships no prices). **Almost no vendor in this category publishes a price list.** Every figure
below is either from a vendor page (stated) or from a third-party aggregator/review site, which can be
wrong, outdated or inconsistent. Treat all of it as orders of magnitude to validate with real quotes.

## What the market charges

| Vendor / product | Category | Model | Figure found | Confidence |
|---|---|---|---|---|
| [Tenable One](https://docs.tenable.com/quick-reference/licensing-guide/Content/t1-foundation-advanced-licensing.htm) | Exposure management (CTEM) | per asset, quote-based | "$50,000+/year" (tracker, per [UnderDefense](https://underdefense.com/industry-pricings/tenable-pricing-2025-ultimate-guide-for-security-products/)); a benchmark site lists **$28–$90 per asset/year** list for Tenable products, with 20–40% enterprise discount and 8–12% extra for 3-year terms ([VendorBenchmark](https://vendorbenchmark.com/vendors/tenable-pricing)), unclear whether that covers Tenable One | low |
| [Rapid7 Exposure Command](https://www.rapid7.com/products/command/pricing/) | Exposure management | per asset, tiered | vendor page says priced per asset with decreasing tiers; third-party start "**$23/asset**" ([Vendr](https://vendr.com/marketplace/rapid7), may be outdated); AWS Marketplace band **$33,645 for 1,001–1,500 assets** | medium |
| [Rapid7 InsightVM](https://rapid7.com/products/insightvm/pricing) | Vulnerability mgmt | per asset, published | about **$19–$26 per asset/year** across the 250–1,250 asset tiers (sources disagree on which tier has the lowest rate) | medium |
| [Pentera](https://www.synack.com/?p=27334) | Automated pentest / security validation | annual subscription by asset scope + modules | about **$35,000/yr** entry (Core), **$50–100k** with more modules, **>$100k** full platform; one user reports ~$120k/yr ([PeerSpot](https://www.peerspot.com/products/pentera-pricing)) | low–medium |
| Picus, SafeBreach, Cymulate, AttackIQ | Breach & attack simulation | quote, by endpoints/modules | **no reliable figure**: not public ([AttackIQ on G2](https://www.g2.com/products/attackiq-platform/pricing), [Cymulate FAQ](https://cymulate.com/blog/secops-roundtable-security-validation-and-exposure-management/)); a "$4,999/yr" Picus value is unverified | very low |
| [XM Cyber](https://peerspot.com/questions/what-is-your-experience-regarding-pricing-and-costs-for-xm-cyber) | Attack-path / CTEM | per agent/asset, quote | no figure; reviewers call it expensive | very low |
| [Intruder](https://intruder.io/pricing) | Vulnerability / attack-surface (SMB) | monthly plans, per target | third parties: Cloud about **$299/mo**, Pro about **$499/mo**, about 20% off annual; AWS Marketplace listing **$10,923/yr** for 100 infrastructure targets ([ethicalhacking.ai](https://ethicalhacking.ai/pricing/intruder-pricing)); vendor page itself looked quote-based | low–medium |
| [Kubecost (IBM)](https://www.trustradius.com/products/ibm-kubecost/pricing) | Kubernetes FinOps | free tier + enterprise quote | free "Foundations" tier capped at 250 cores/cluster, 15-day retention; an old "Business" plan at **$449/mo per 100 nodes** (TrustRadius, possibly outdated); Enterprise quote only ([Finout](https://www.finout.io/blog/kubecost-pros/cons-pricing-tutorial-alternatives-2026-guide)) | low |

## What can be concluded (and what cannot)

* **Unit of price is the asset** (IPs, cloud workloads, containers, identities, web apps) for exposure
  management; **endpoints + modules** for simulation/validation tools. Run-count pricing, which is what
  `art_sim.billing` meters today, is *not* how this market charges.
* Exposure management lands around **$20–$90 per asset per year** at list, falling with volume, and
  **$30k–$100k+/year** for a mid-size enterprise. Automated pentest/BAS starts around **$35k/yr**.
* SMB-oriented scanners publish **hundreds of dollars per month**; enterprise tools are quote-only with
  multi-year discounts (roughly 8–40% off list in the sources above).
* Nothing found gives the **margin or cost to serve**; competitors' real transaction prices (post
  negotiation) are unknown.

## Suggested approach for this product (a hypothesis, not a fact)

This platform is simulation-only and defensive, with Choke Point prioritisation and tenant isolation. It is
earlier-stage than the vendors above (no discovery connectors yet, no durable ledger, no payment provider),
so list prices at the level of Pentera/Tenable are not justified yet. A defensible starting structure:

1. **Price per monitored asset per year**, tiered by volume, to match buyer expectations; keep a run quota
   as a fair-use cap rather than the price driver.
2. **Starter** (self-serve, small asset band, monthly) positioned near the SMB scanners; **Team** with
   Choke Points and compliance evidence; **Enterprise** by quote with SSO/OIDC, durable audit forwarding.
3. Anchor the per-asset rate **below the Rapid7/Tenable range ($20–$90)** until connectors and a track
   record exist, and validate with 5–10 buyer conversations or vendor quotes.

This hypothesis is implemented as **template plans** (Starter 299 USD/month and Team 499 USD/month, both -20% annual,
mirroring the Intruder figures; Enterprise per asset 30/25/20 USD by volume tier, inside the Rapid7 band) in
`art_sim.billing.examples`, described in [compliance-and-billing](compliance-and-billing.md). They are labelled
hypothetical and are not loaded by default. Early-access pricing is a per-subscription negotiated discount, not a
published price. Step 4 (validate with 5-10 buyers or vendor quotes) is a human task and is **not done**.

Do **not** treat any number here as the price. Setting prices needs inputs this repository does not have:
cost to serve per tenant, target gross margin, willingness-to-pay from real prospects.

## Gaps this exposes in the billing code

* `assets_monitored` now exists as a **cap and pricing input**, but nothing measures it until the discovery
  connectors exist; per-asset amounts stay unknown until then.
* Volume tiers, annual vs monthly billing and negotiated discounts are implemented; multi-year terms and
  private marketplace offers are not.
* Still no payment provider and no durable ledger ([compliance-and-billing](compliance-and-billing.md)).
