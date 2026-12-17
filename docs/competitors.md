# Competitor comparison

Checked on 17 Dec 2026 from public pages only. Most of this is vendor marketing, and the table records what each vendor says, not what was tested. "Not stated" means no public source was found. Third party sources are marked as such.

## Summary table

| Product | Target customer | Sources it connects | Usage aware | Recommendations | Non human identities | AI agents | Setup time | Pricing model |
|---|---|---|---|---|---|---|---|---|
| SailPoint Identity Security Cloud | Large enterprise [1] | Unified identity data model across hybrid environments [2] | Says its models analyse real access and usage patterns [3] | ML certify or revoke recommendations from peer groups and graph analytics [3][4] | Human, machine and non employee identities [2] | Listed among identity types it covers [5] | Not stated | Not public [1] |
| Saviynt Identity Cloud | Large enterprise [6] | Human users, machines and workloads; on prem, cloud and hybrid [7] | Uses usage patterns in its recommendation engine [8] | Intelligent Recommendations with peer analytics, usage and risk; claims up to 75% of review decisions automated [8][9] | Machines and workloads [7] | Not stated | Not stated | AWS Marketplace lists modules at $100,000 for 12 months [7] |
| Okta Identity Governance | Okta customers | More than 600 native integrations [10] | Finds inactive app users [10] | Governance Analyzer recommendations [10] | Privileged accounts [11] | Says it covers AI [11] | Not stated | Subscription, per user per month [12]; governance in quoted tiers [13] |
| Veza (now part of ServiceNow) | Large enterprise, about 150 customers at acquisition [14] | Cloud, SaaS and on prem through its Access Graph [15] | Says it removes unused permissions [16] | Access Review Agent that prioritises high risk items [17] | Yes, with blast radius and human ownership [15] | AI Agent Security product, Dec 2025 [18] | Not stated | Not public |
| ConductorOne (C1) | Mid market [19] | Sits on top of the identity provider and connected apps [20] | Users report it finds unused access [21] | Risk based review recommendations [22] | Yes, per a competitor's page [20] | Not stated | Not stated | Quote based on managed identities and modules (third party) [23] |
| Lumos | Mid market [24] | Identity, app and employee data [25] | Says it shows when access was last used [26] | Albus agent recommends; humans approve [25][27] | Yes [27] | Yes, including MCP governance [27] | G2 user average: 2 months to implement [28] | Subscription tiers by users and features [29] |
| GitHub native settings | Every GitHub org | GitHub only | No usage on access pages; dormant users report is Enterprise only [30] | None | Deploy keys and apps on separate per repo and org pages | No | None | Included; CSV export needs Enterprise [31] |

## Notes per product

**SailPoint.** The most established IGA vendor here. Its certification recommendations compare a user's access with their peers. G2 reviews are mostly from enterprises.

**Saviynt.** Converged IGA, application access and PAM. Its Intelligence suite adds access recommendations built on peer analytics, usage and risk. The AWS Marketplace prices show it is bought at enterprise scale.

**Okta Identity Governance.** Built on Okta's identity provider and its integration catalogue. It is the natural choice for teams already on Okta. Reviews are certification campaigns.

**Veza.** Built around an access graph that maps effective permissions across systems. It has focused on non human identities and AI agents. ServiceNow completed its acquisition of Veza on 2 March 2026 [14], so it is now sold inside a larger platform.

**ConductorOne (C1).** Mid market focus: access reviews, requests and just in time access. Its pricing is not public. The pricing details above come from a third party site and should be confirmed with the vendor.

**Lumos.** Mid market, with an AI identity agent called Albus that drafts review recommendations. Humans approve the decisions. It also covers SaaS spend and MCP server governance.

**GitHub native settings.** Org owners can see people and teams with access to a repo in its settings. Exporting that list as CSV is limited to GitHub Enterprise Cloud [31]. The dormant users report is also an Enterprise feature. It uses a fixed 30 day window and does not count access through personal access tokens, SSH keys or GitHub Apps [30]. There is no usage per repo and no recommendation.

## Where AccessGuide fits

| Gap | AccessGuide's answer |
|---|---|
| Enterprise tools are priced and sold for large companies | Free, open source, runs locally |
| GitHub shows access one repo at a time | One graph across the org, with every access path |
| No usage on GitHub's access pages | Last write type activity per identity per repo |
| No explanation of how access was granted | Direct, team, nested team, base permission, app and key paths |
| No recommendation | Keep, downgrade, remove or ask, with a reason |

AccessGuide does not compete with these products for enterprises. It covers a much smaller scope: GitHub and AWS, small orgs, and no HR or identity provider data. Its purpose is to test, on real data, whether usage and peer context make access reviews decidable.

## Sources

1. G2, ConductorOne vs SailPoint: https://www.g2.com/compare/conductorone-vs-sailpoint
2. SailPoint, machine learning services: https://www.sailpoint.com/en-au/products/identity-security-cloud/atlas/common-services/machine-learning
3. SailPoint, AI services: https://www.sailpoint.com/products/identity-security-cloud/atlas/common-services/ai-services
4. SailPoint Trust Center, AI features: https://www.sailpoint.com/why-us/trust/ai
5. SailPoint blog, identity security with AI: https://www.sailpoint.com/blog/reimagine-identity-security-with-ai
6. G2, Saviynt: https://g2.com/products/saviynt-saviynt/reviews
7. AWS Marketplace, Saviynt Identity Cloud: https://aws.amazon.com/marketplace/pp/B07YQ54WNS
8. Saviynt, Intelligence Suite press release: https://saviynt.com/ja/press-release/saviynt-unveils-its-cutting-edge-intelligence-suite-to-revolutionize-identity-security
9. Saviynt, Intelligence solution guide (PDF): https://saviynt.com/hubfs/Saviynt%20Intelligence%20SG%202024_0903.pdf
10. Okta, Identity Governance: https://www.okta.com/en-ca/products/identity-governance/
11. Okta, Identity Governance: https://www.okta.com/products/identity-governance/
12. Gartner Peer Insights, Okta Identity Governance: https://www.gartner.com/reviews/market/identity-governance-administration/vendor/okta/product/okta-identity-governance/likes-dislikes
13. Okta, pricing: https://okta.com/pricing/
14. Built In, ServiceNow acquires Veza: https://builtin.com/articles/servicenow-acquires-veza-20251210 and ServiceNow press release with closing update: https://newsroom.servicenow.com/press-releases/details/2025/ServiceNow-to-Expand-Security-Portfolio-With-Acquisition-of-Vezas-Leading-AI-native-Identity-Security-Platform/default.aspx
15. ServiceNow, Veza product page: https://www.servicenow.com/au/products/veza.html
16. Veza blog, Veza and ServiceNow: https://veza.com/blog/veza-servicenow-the-enterprise-agent-identity-control-plane/
17. Help Net Security, Veza Access Agents: https://www.helpnetsecurity.com/2026/02/25/veza-access-agents/
18. Help Net Security, Veza AI Agent Security: https://www.helpnetsecurity.com/2025/12/08/veza-ai-agent-security/
19. G2, ConductorOne vs SailPoint (market segment): https://www.g2.com/compare/conductorone-vs-sailpoint
20. Lumos, ConductorOne competitors (competitor source): https://www.lumos.com/identity-matters/identity-governance/conductorone-competitors-and-alternatives
21. G2, ConductorOne reviews: https://g2.com/products/conductorone/reviews?page=2
22. Toolradar, ConductorOne: https://toolradar.com/tools/conductorone
23. Enterprise DNA, ConductorOne pricing (third party): https://enterprisedna.co/omni/instead-of/conductorone/pricing
24. G2, Lumos vs SailPoint: https://www.g2.com/compare/lumos-vs-sailpoint
25. Monetizely, Lumos profile: https://www.getmonetizely.com/companies/lumos
26. AWS Marketplace, Lumos: https://aws.amazon.com/marketplace/pp/prodview-g7fmrspbd3c2i
27. Lumos, product index: https://www.lumos.com/llms.txt
28. G2, Lumos pricing: https://www.g2.com/products/lumos/pricing
29. Gartner Peer Insights, Lumos Next-Gen IGA: https://www.gartner.com/reviews/market/identity-governance-administration/vendor/lumos/product/lumos-next-gen-iga
30. GitHub Docs, managing dormant users: https://docs.github.com/en/enterprise-cloud@latest/admin/managing-accounts-and-repositories/managing-users-in-your-enterprise/managing-dormant-users
31. GitHub Docs, viewing people with access to your repository: https://docs.github.com/en/enterprise-cloud@latest/organizations/managing-user-access-to-your-organizations-repositories/managing-repository-roles/viewing-people-with-access-to-your-repository
