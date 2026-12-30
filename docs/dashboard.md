# Ruleset dashboard

Generated from the verified release on every update; do not edit.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/overview-dark.svg">
  <img alt="15 of 15 sources current; 5,041 unique Windows detections (7,813 entries in rules_windows_all.json); 330 Linux rules; 54 experimental correlations; rules last changed 2026-12-30. Severity of unique detections: informational 139, low 378, medium 2,162, high 2,048, critical 319." src="assets/overview-light.svg" width="100%">
</picture>

## Sources

| Source | Status | License | Revision | Last success (UTC) | Detection rules |
|---|---|---|---|---|---:|
| [sigmahq](https://github.com/SigmaHQ/sigma) | current | DRL-1.1 | [7e5653f48a85](https://github.com/SigmaHQ/sigma/tree/7e5653f48a85fd2e12f79f2ead7451776e49dce0) | 2026-12-23 07:21 | 3,060 |
| [adpack](https://github.com/404SecNotFound/Active-Directory-Pentest-Detection-Pack) | current | MIT | [00bfe53ad2da](https://github.com/404SecNotFound/Active-Directory-Pentest-Detection-Pack/tree/00bfe53ad2da9074cf2207d8473fc2e893d64e56) | 2026-12-23 07:22 | 208 |
| [dragon](https://github.com/frknaykc/Dragon-ThreatResearchHQ) | current | MIT | [47b5f65e6e65](https://github.com/frknaykc/Dragon-ThreatResearchHQ/tree/47b5f65e6e65dc9ce1a4829242cf61ff6e12eb98) | 2026-12-23 07:22 | 37 |
| [hatchepsoute](https://github.com/Hatchepsoute/sigma-rules) | current | Apache-2.0 | [a0e04d88249f](https://github.com/Hatchepsoute/sigma-rules/tree/a0e04d88249f410f7049cc7d0743031aedc8e384) | 2026-12-23 07:22 | 166 |
| [hayabusa](https://github.com/Yamato-Security/hayabusa-rules) | current | DRL-1.1 | [259081afba55](https://github.com/Yamato-Security/hayabusa-rules/tree/259081afba55d11a2d121dc86116243a46781051) | 2026-12-25 07:46 | 203 |
| [huntress](https://github.com/huntresslabs/threat-intel) | current | MIT | [f4e2443f01b7](https://github.com/huntresslabs/threat-intel/tree/f4e2443f01b73e3f6cc8056d0d0844f8f716d9b1) | 2026-12-30 08:01 | 46 |
| [joesecurity](https://github.com/joesecurity/sigma-rules) | current | GPL-3.0 | [cb91be06c8c9](https://github.com/joesecurity/sigma-rules/tree/cb91be06c8c95ce63aa9aa5006a7835678136a96) | 2026-12-23 07:22 | 110 |
| [loldrivers](https://github.com/magicsword-io/LOLDrivers) | current | Apache-2.0 | [59c904e1c3f7](https://github.com/magicsword-io/LOLDrivers/tree/59c904e1c3f7b6cc4bc600e96950f980a91bd8c5) | 2026-12-23 07:22 | 6 |
| [lolrmm](https://github.com/magicsword-io/LOLRMM) | current | Apache-2.0 | [080b33950dfc](https://github.com/magicsword-io/LOLRMM/tree/080b33950dfcbb52fcbcc107d3db60cd392326f0) | 2026-12-23 07:22 | 702 |
| [mbabinski](https://github.com/mbabinski/Sigma-Rules) | current | GPL-3.0 | [9dea7a5c15cf](https://github.com/mbabinski/Sigma-Rules/tree/9dea7a5c15cfd422ec320e7fabd93f0c3634181d) | 2026-12-23 07:22 | 208 |
| [mdecrevoisier](https://github.com/mdecrevoisier/SIGMA-detection-rules) | current | CC0-1.0 | [d61408af8769](https://github.com/mdecrevoisier/SIGMA-detection-rules/tree/d61408af8769c74c96296b7ccc92d4bc3abb15af) | 2026-12-23 07:22 | 330 |
| [reversinglabs](https://github.com/reversinglabs/reversinglabs-siem-rules) | current | MIT | [23fc452b527f](https://github.com/reversinglabs/reversinglabs-siem-rules/tree/23fc452b527f2f8e08c26c6dffc0f734e750a2be) | 2026-12-23 07:22 | 7 |
| [tsale](https://github.com/tsale/Sigma_rules) | current | GPL-3.0 | [f5190e6b6c5b](https://github.com/tsale/Sigma_rules/tree/f5190e6b6c5ba9e6729845f13ac916590e90b0d8) | 2026-12-23 07:22 | 47 |
| [tyrian](https://github.com/zshguy/tyrian-detection-pack) | current | MIT | [b2cea417bcbd](https://github.com/zshguy/tyrian-detection-pack/tree/b2cea417bcbd1316ac571b29a5dc459ce387a7c2) | 2026-12-23 07:22 | 73 |
| [wrg11](https://github.com/WRG-11/wrg-sigma-rules) | current | MIT | [706e7980dfc3](https://github.com/WRG-11/wrg-sigma-rules/tree/706e7980dfc30309cea4286ff0014aadb00dc1b9) | 2026-12-30 08:01 | 211 |

## Inside `rules_windows_all.json`

Unique detections per severity, counting each rule once:

| Info | Low | Medium | High | Critical |
|---:|---:|---:|---:|---:|
| 139 | 378 | 2,162 | 2,048 | 319 |

A rule with several tactics counts once per tactic.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/tactics-dark.svg">
  <img alt="Unique detections per ATT&amp;CK tactic; the table below lists the values." src="assets/tactics-light.svg" width="100%">
</picture>

<details>
<summary>ATT&CK tactic table</summary>

| ATT&CK tactic | Rules |
|---|---:|
| Reconnaissance | 14 |
| Resource Development | 29 |
| Initial Access | 167 |
| Execution | 1,186 |
| Persistence | 887 |
| Privilege Escalation | 724 |
| Defense Evasion | 290 |
| Defense Impairment | 347 |
| Stealth | 938 |
| Credential Access | 481 |
| Discovery | 226 |
| Lateral Movement | 242 |
| Collection | 96 |
| Command and Control | 959 |
| Exfiltration | 72 |
| Impact | 136 |
| (no tactic tag) | 372 |

</details>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/logsources-dark.svg">
  <img alt="Unique detections per log source, top 15; the table below lists the values." src="assets/logsources-light.svg" width="100%">
</picture>

<details>
<summary>Log source table</summary>

| Log source (top 15) | Rules |
|---|---:|
| process_creation | 2,343 |
| service: security | 476 |
| file_event | 395 |
| network_connection | 311 |
| registry_set | 256 |
| ps_script | 224 |
| image_load | 145 |
| service: sysmon | 115 |
| service: system | 115 |
| registry_event | 114 |
| ps_module | 70 |
| dns_query | 54 |
| process_access | 43 |
| service: application | 42 |
| ps_classic_script | 35 |

</details>

## Detection rulesets

| Ruleset | Entries | Unique IDs | Info | Low | Medium | High | Critical |
|---|---:|---:|---:|---:|---:|---:|---:|
| [rules_windows_all.json](../rules_windows_all.json) | 7,813 | 5,041 | 146 | 564 | 3,368 | 3,221 | 514 |
| [rules_linux.json](../rules_linux.json) | 217 | 217 | 6 | 56 | 71 | 79 | 5 |
| [rules_windows_generic.json](../rules_windows_generic.json) | 2,279 | 2,279 | 11 | 164 | 906 | 1,098 | 100 |
| [rules_windows_merged.json](../rules_windows_merged.json) | 4,527 | 2,843 | 17 | 296 | 1,792 | 2,217 | 205 |
| [rules_windows_sysmon.json](../rules_windows_sysmon.json) | 2,843 | 2,843 | 13 | 206 | 1,127 | 1,370 | 127 |
| [rules_adpack_windows_generic.json](../rules_adpack_windows_generic.json) | 175 | 175 | 19 | 4 | 48 | 83 | 21 |
| [rules_adpack_windows_merged.json](../rules_adpack_windows_merged.json) | 260 | 208 | 21 | 8 | 67 | 133 | 31 |
| [rules_adpack_windows_sysmon.json](../rules_adpack_windows_sysmon.json) | 208 | 208 | 20 | 7 | 52 | 101 | 28 |
| [rules_dragon_linux.json](../rules_dragon_linux.json) | 5 | 5 | 0 | 0 | 0 | 1 | 4 |
| [rules_dragon_windows_generic.json](../rules_dragon_windows_generic.json) | 29 | 29 | 0 | 0 | 1 | 21 | 7 |
| [rules_dragon_windows_merged.json](../rules_dragon_windows_merged.json) | 61 | 32 | 0 | 0 | 2 | 44 | 15 |
| [rules_dragon_windows_sysmon.json](../rules_dragon_windows_sysmon.json) | 32 | 32 | 0 | 0 | 1 | 23 | 8 |
| [rules_hatchepsoute_linux.json](../rules_hatchepsoute_linux.json) | 58 | 58 | 0 | 1 | 11 | 32 | 14 |
| [rules_hatchepsoute_windows_generic.json](../rules_hatchepsoute_windows_generic.json) | 81 | 81 | 0 | 0 | 25 | 41 | 15 |
| [rules_hatchepsoute_windows_merged.json](../rules_hatchepsoute_windows_merged.json) | 177 | 108 | 0 | 0 | 54 | 86 | 37 |
| [rules_hatchepsoute_windows_sysmon.json](../rules_hatchepsoute_windows_sysmon.json) | 108 | 108 | 0 | 0 | 32 | 53 | 23 |
| [rules_hayabusa_windows_native.json](../rules_hayabusa_windows_native.json) | 203 | 203 | 102 | 28 | 45 | 27 | 1 |
| [rules_huntress_windows_generic.json](../rules_huntress_windows_generic.json) | 42 | 42 | 3 | 2 | 13 | 23 | 1 |
| [rules_huntress_windows_merged.json](../rules_huntress_windows_merged.json) | 83 | 46 | 5 | 4 | 29 | 43 | 2 |
| [rules_huntress_windows_sysmon.json](../rules_huntress_windows_sysmon.json) | 46 | 46 | 3 | 2 | 17 | 23 | 1 |
| [rules_joesecurity_windows_generic.json](../rules_joesecurity_windows_generic.json) | 110 | 110 | 0 | 1 | 0 | 1 | 108 |
| [rules_joesecurity_windows_merged.json](../rules_joesecurity_windows_merged.json) | 201 | 110 | 0 | 2 | 0 | 2 | 197 |
| [rules_joesecurity_windows_sysmon.json](../rules_joesecurity_windows_sysmon.json) | 110 | 110 | 0 | 1 | 0 | 1 | 108 |
| [rules_loldrivers_windows_sysmon.json](../rules_loldrivers_windows_sysmon.json) | 6 | 6 | 0 | 2 | 0 | 4 | 0 |
| [rules_lolrmm_windows_generic.json](../rules_lolrmm_windows_generic.json) | 376 | 376 | 0 | 0 | 374 | 2 | 0 |
| [rules_lolrmm_windows_merged.json](../rules_lolrmm_windows_merged.json) | 1,078 | 702 | 0 | 0 | 1,074 | 4 | 0 |
| [rules_lolrmm_windows_sysmon.json](../rules_lolrmm_windows_sysmon.json) | 702 | 702 | 0 | 0 | 700 | 2 | 0 |
| [rules_mbabinski_windows_generic.json](../rules_mbabinski_windows_generic.json) | 158 | 157 | 0 | 88 | 19 | 51 | 0 |
| [rules_mbabinski_windows_merged.json](../rules_mbabinski_windows_merged.json) | 357 | 208 | 0 | 199 | 43 | 115 | 0 |
| [rules_mbabinski_windows_sysmon.json](../rules_mbabinski_windows_sysmon.json) | 209 | 208 | 0 | 115 | 26 | 68 | 0 |
| [rules_mdecrevoisier_windows_generic.json](../rules_mdecrevoisier_windows_generic.json) | 321 | 321 | 0 | 2 | 73 | 243 | 3 |
| [rules_mdecrevoisier_windows_merged.json](../rules_mdecrevoisier_windows_merged.json) | 427 | 330 | 0 | 4 | 90 | 328 | 5 |
| [rules_mdecrevoisier_windows_sysmon.json](../rules_mdecrevoisier_windows_sysmon.json) | 330 | 330 | 0 | 2 | 73 | 252 | 3 |
| [rules_reversinglabs_windows_generic.json](../rules_reversinglabs_windows_generic.json) | 3 | 3 | 0 | 2 | 1 | 0 | 0 |
| [rules_reversinglabs_windows_merged.json](../rules_reversinglabs_windows_merged.json) | 9 | 7 | 0 | 4 | 2 | 3 | 0 |
| [rules_reversinglabs_windows_sysmon.json](../rules_reversinglabs_windows_sysmon.json) | 7 | 7 | 0 | 2 | 2 | 3 | 0 |
| [rules_tsale_windows_generic.json](../rules_tsale_windows_generic.json) | 46 | 46 | 0 | 0 | 8 | 38 | 0 |
| [rules_tsale_windows_merged.json](../rules_tsale_windows_merged.json) | 89 | 47 | 0 | 0 | 16 | 73 | 0 |
| [rules_tsale_windows_sysmon.json](../rules_tsale_windows_sysmon.json) | 47 | 47 | 0 | 0 | 9 | 38 | 0 |
| [rules_tyrian_linux.json](../rules_tyrian_linux.json) | 15 | 15 | 0 | 0 | 3 | 8 | 4 |
| [rules_tyrian_windows_generic.json](../rules_tyrian_windows_generic.json) | 57 | 57 | 0 | 0 | 9 | 29 | 19 |
| [rules_tyrian_windows_merged.json](../rules_tyrian_windows_merged.json) | 61 | 58 | 0 | 0 | 9 | 33 | 19 |
| [rules_tyrian_windows_sysmon.json](../rules_tyrian_windows_sysmon.json) | 58 | 58 | 0 | 0 | 9 | 30 | 19 |
| [rules_wrg11_linux.json](../rules_wrg11_linux.json) | 35 | 35 | 0 | 1 | 21 | 13 | 0 |
| [rules_wrg11_windows_generic.json](../rules_wrg11_windows_generic.json) | 114 | 114 | 1 | 10 | 65 | 37 | 1 |
| [rules_wrg11_windows_merged.json](../rules_wrg11_windows_merged.json) | 274 | 176 | 1 | 17 | 145 | 109 | 2 |
| [rules_wrg11_windows_sysmon.json](../rules_wrg11_windows_sysmon.json) | 175 | 175 | 0 | 13 | 87 | 74 | 1 |

## Experimental correlation rulesets

Zircolite 4.1 or newer runs these; see [experimental/](../experimental/README.md).

| Ruleset | Entries | Unique IDs | Info | Low | Medium | High | Critical |
|---|---:|---:|---:|---:|---:|---:|---:|
| [rules_adpack_windows_generic_correlation.json](../experimental/rules_adpack_windows_generic_correlation.json) | 19 | 19 | 1 | 2 | 8 | 5 | 3 |
| [rules_adpack_windows_merged_correlation.json](../experimental/rules_adpack_windows_merged_correlation.json) | 20 | 19 | 1 | 2 | 8 | 5 | 4 |
| [rules_adpack_windows_sysmon_correlation.json](../experimental/rules_adpack_windows_sysmon_correlation.json) | 19 | 19 | 1 | 2 | 8 | 5 | 3 |
| [rules_hatchepsoute_windows_merged_correlation.json](../experimental/rules_hatchepsoute_windows_merged_correlation.json) | 1 | 1 | 0 | 0 | 0 | 1 | 0 |
| [rules_hatchepsoute_windows_sysmon_correlation.json](../experimental/rules_hatchepsoute_windows_sysmon_correlation.json) | 1 | 1 | 0 | 0 | 0 | 1 | 0 |
| [rules_hayabusa_windows_native_correlation.json](../experimental/rules_hayabusa_windows_native_correlation.json) | 3 | 3 | 0 | 0 | 3 | 0 | 0 |
| [rules_mbabinski_windows_generic_correlation.json](../experimental/rules_mbabinski_windows_generic_correlation.json) | 2 | 2 | 0 | 0 | 2 | 0 | 0 |
| [rules_mbabinski_windows_merged_correlation.json](../experimental/rules_mbabinski_windows_merged_correlation.json) | 3 | 2 | 0 | 0 | 3 | 0 | 0 |
| [rules_mbabinski_windows_sysmon_correlation.json](../experimental/rules_mbabinski_windows_sysmon_correlation.json) | 2 | 2 | 0 | 0 | 2 | 0 | 0 |
| [rules_mdecrevoisier_windows_generic_correlation.json](../experimental/rules_mdecrevoisier_windows_generic_correlation.json) | 7 | 7 | 0 | 0 | 0 | 7 | 0 |
| [rules_mdecrevoisier_windows_merged_correlation.json](../experimental/rules_mdecrevoisier_windows_merged_correlation.json) | 7 | 7 | 0 | 0 | 0 | 7 | 0 |
| [rules_mdecrevoisier_windows_sysmon_correlation.json](../experimental/rules_mdecrevoisier_windows_sysmon_correlation.json) | 7 | 7 | 0 | 0 | 0 | 7 | 0 |
| [rules_wrg11_linux_correlation.json](../experimental/rules_wrg11_linux_correlation.json) | 2 | 2 | 0 | 0 | 1 | 1 | 0 |
| [rules_wrg11_windows_generic_correlation.json](../experimental/rules_wrg11_windows_generic_correlation.json) | 11 | 11 | 0 | 0 | 11 | 0 | 0 |
| [rules_wrg11_windows_merged_correlation.json](../experimental/rules_wrg11_windows_merged_correlation.json) | 24 | 20 | 0 | 0 | 23 | 1 | 0 |
| [rules_wrg11_windows_sysmon_correlation.json](../experimental/rules_wrg11_windows_sysmon_correlation.json) | 20 | 20 | 0 | 0 | 19 | 1 | 0 |

Entries are exported rule objects; SQL variants of one rule share its ID. Profiles overlap, so do not add counts across files. Severity columns count entries at each exact level.
