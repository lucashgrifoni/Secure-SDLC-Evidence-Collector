# Changelog

All notable changes to this project are documented in this file. The
format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and the project adheres to [Semantic Versioning](https://semver.org/).

## [4.4.0](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/compare/v4.3.6...v4.4.0) (2026-12-29)


### Added

* **cli:** add pack to keep a bundle with the files its evidence came from ([#62](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/62)) ([920c8a0](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/920c8a0f65844825b6f3f6335371886cf466ef89))
* **cli:** check the artifacts of a bundle with verify --artifact-root ([#49](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/49)) ([7b8d350](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/7b8d35059789d7ab80cf23c8bc35103aea4e3eab))
* **cli:** check the control ids of waivers with exceptions validate --catalog ([#33](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/33)) ([16a41bc](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/16a41bcc85f5a62076224b3c13f853785d78080a))
* **cli:** check the reports next to a bundle with verify --reports ([#46](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/46)) ([9ae840d](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/9ae840d19437092dd525fb0aef83d35108ca27de))
* **cli:** compare the artifacts with the evidence in evaluate ([#35](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/35)) ([7e13e2f](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/7e13e2fedcb70b22ae697fe468ba96fef1e08195))
* **cli:** find a bundle that contradicts itself with verify --consistency ([#48](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/48)) ([a00c80d](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/a00c80d4b6fa12d579bd642042b438c8e479f6f8))
* **cli:** merge the evidence of several files in evaluate ([#34](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/34)) ([5483f00](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/5483f00f52328508b8cbaffd404367181608642e))
* **cli:** name who answers for a VEX document with vex --author ([#50](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/50)) ([c946af3](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/c946af37940863bcb16eb330ccf0900431a43dd1))
* **cli:** stop on unused inputs with --strict-inputs ([#23](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/23)) ([21cd065](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/21cd0655a6704188b88544ead69c19b0b63f3af2))
* **cli:** warn when statement uses the witness or slsa-provenance type ([#51](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/51)) ([2468208](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/24682081d184d5a30447e8452c2ffd6eb1839233))
* **collector:** read the SBOM inside an attestation ([#63](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/63)) ([f00d805](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/f00d8058f6afa738a025a487745afdabeadcabb3))
* **exporters:** name the digest of the bundle in every document made from it ([#47](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/47)) ([ace401e](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/ace401e7af451eebae2c29002969ecb2c9e0933e))
* **exporters:** take over the lock that a killed process left ([#31](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/31)) ([c2f9461](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/c2f9461416d5bcc5b0336a2a1f8a333b882b212d))
* **exporters:** write the verdict as a SLSA verification summary ([#58](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/58)) ([54586aa](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/54586aacfa31a5b7f0d91dc323e44f47b1e2524d))
* **github:** find the pull request of a release commit ([#67](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/67)) ([5f641d6](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/5f641d66669d0404f144b50dfd46955986bc2276))


### Fixed

* **cli:** keep the exit code when nobody reads stderr ([#52](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/52)) ([053f189](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/053f189759877c0155c8b7bb5de9de0cea84d055))
* **collector:** do not count a VEX or a CBOM as the SBOM of a release ([#64](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/64)) ([ff0a396](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/ff0a39651aba304f417056bb444626c425ea6371))
* **collector:** read a file with two attestations of one artifact ([#61](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/61)) ([a542745](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/a542745fb7ea83f4cdfe1f887581b6af8205ab31))
* **collector:** stop counting JSON files of other tools as evidence ([#53](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/53)) ([176bf77](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/176bf77650e1bc7e06373eb55031ebb552fe61e3))
* **exporters:** render the reports and the OSCAL catalog from the bundle and the catalog alone ([#45](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/45)) ([e5f58fc](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/e5f58fc28752b15d87ba53765fecfa5a196513f6))
* **github:** count an approval only from an account that can write ([#66](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/66)) ([f0672b6](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/f0672b6340a77264a5247ecf803de33e4d2963bc))
* **github:** say in one line why a pull request could not be read ([#65](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/65)) ([80a8f30](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/80a8f308b8eef85f0d524344963f2332942cf6f8))
* **normalizers:** record the reports of IaC scanners as iac_scan ([#54](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/54)) ([5fb9fe8](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/5fb9fe8d05503318c1850ae4086d134ccd09798f))
* **parsers:** accept emoji in JSON inputs and file names that are not UTF-8 ([#44](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/44)) ([93ae90e](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/93ae90e6c19b87304912f1ddc90d0b3b60f7c830))
* **parsers:** ignore an own statement that was signed as a whole file ([#57](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/57)) ([769a5f2](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/769a5f2f327e4a40465d917439bede5b65fe76ff))
* **parsers:** read reports with thousands of entries in seconds ([#60](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/60)) ([aa1285e](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/aa1285ed90e2788de818487757e0bfef58a4b37f))

## [4.3.6](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/compare/v4.3.5...v4.3.6) (2026-12-23)


### Fixed

* **docker:** move the base image to the current python:3.12-slim-bookworm digest ([#40](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/40)) ([0d156bc](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/0d156bcaacd8912dc73874e7962367adb91104a4))
* **parsers:** read YAML the same with every PyYAML version and update it to 6.0.5 ([#39](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/39)) ([581c98a](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/581c98a7d110dfcedc17030a40a5735ec0a66016))

## [4.3.5](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/compare/v4.3.4...v4.3.5) (2026-12-22)


### Fixed

* **cli:** explain a long output path when its folder is created ([#37](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/37)) ([ef1feb4](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/ef1feb4565964ceb58dbbb13e50c12daeb3b4ee9))
* **cli:** load every bundle through one reader ([#19](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/19)) ([ef5d470](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/ef5d470ff91410073d11ee285be62e3d2c1a51ac))
* **cli:** name the option or the file of a bad input ([#28](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/28)) ([712a38a](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/712a38a7d3b365f1ee174cd3e58bda31020bb43e))
* **cli:** never replace a file the command read with its output ([#27](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/27)) ([80f785c](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/80f785c8c8529a73a3b04aaf9c6b88412da9c0c5))
* **cli:** say which control catalog is in use ([#30](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/30)) ([9d4030d](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/9d4030d64113f0758c66c16d57ee44998c9dbd49))
* **cli:** show text from the inputs as text in the terminal ([#29](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/29)) ([30d6360](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/30d6360f5bfa55cbdd0969334d013f9c5ff54ce6))
* **collectors:** report lost records and ignore this tool's own Statements ([#22](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/22)) ([35d415f](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/35d415f66aefef6c3950f998d27f7ed99937961e))
* **controls:** say when a partial control requires no evidence ([#32](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/32)) ([b946cbc](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/b946cbc3231a2530702e6b36ab4785a0a13de754))
* **enrich:** limit feed size and report cut feeds and unscored CVEs ([#24](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/24)) ([a8fcca7](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/a8fcca719eebb51ab367e22c62f8e6d36a1734d5))
* **garak:** record the verdict garak reports ([#21](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/21)) ([7a4bf14](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/7a4bf14af86dd21a86775af3a5224a268ac2fed6))
* **vex:** keep the reason a source gives and report unused statements ([#25](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/25)) ([0b7b29d](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/0b7b29dfa352b4383392410cf5fad7b24e844ff0))
* **waivers:** say what a waiver covers and name an unknown control ([#26](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/26)) ([7842548](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/7842548fa15154bb9af379c52c27174c6c14eeb5))


### Documentation

* **limitations:** list the known vulnerabilities in two dependencies ([#38](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/38)) ([6510900](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/6510900e2e9e832bdb92ad06d5f7d080c66f6b2a))

## [4.3.4](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/compare/v4.3.3...v4.3.4) (2026-12-21)


### Fixed

* **profiles:** follow ENISA CRA SRP glossary 1.8 ([#16](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/16)) ([2c1223e](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/2c1223e33d29740332668e7277b7a75d278bb073))

## [4.3.3](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/compare/v4.3.2...v4.3.3) (2026-12-08)


### Fixed

* **profiles:** follow FedRAMP CR26 version 33 ([#10](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/10)) ([df67653](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/df67653db96dc7872750570ff7329b832a68eee1))


### CI

* **release:** verify every file in checksums.txt and run on Windows ([#248](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/248)) ([156a9df](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/156a9df64ac8c949bccf34e9b20b131c1a82f020))

## [4.3.2](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/compare/v4.3.1...v4.3.2) (2026-12-03)


### Fixed

* **profiles:** follow ENISA CRA SRP glossary 1.7 ([#245](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/245)) ([b9cf0cd](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/b9cf0cdb40b2c2228f71d1c914cede1903bcc408))

## [4.3.1](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/compare/v4.3.0...v4.3.1) (2026-11-25)


### Fixed

* **bundle:** keep the default bundle id within its limit for long application names ([#240](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/240)) ([2c5f9f5](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/2c5f9f5566d312330e3ea8b022ca96bed8dc1345))
* **cli:** wrap the folded compare list under its marker and say "1 control" ([#237](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/237)) ([e2f19b7](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/e2f19b70ed2a6b20ba459bf5dd9b68685b64b9f0))
* **exporters:** name a folder without write permission and a file used as the output folder ([#238](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/238)) ([dd5e009](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/dd5e009ee92b34ba1c8ae94e6acc1af7026e8892))
* **parsers:** warn on malformed GitLab, JUnit and SARIF values instead of reading them silently ([#239](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/239)) ([d8c2b72](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/d8c2b725a0eb284b1f52452407a7bb9a0592714c))
* **profiles:** follow FedRAMP CR26 2026.11.02.01 and ENISA SRP glossary 1.6 ([#236](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/236)) ([5a263f3](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/5a263f337c6f69122d888a2805b96078bd66c0f6))


### Documentation

* one-line quickstart for any shell, Docker note for Git for Windows, self-hosted docs fonts ([#235](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/235)) ([a3b06f1](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/a3b06f1ef10b42aee20f6d4333a37ceef05f3108))
* title the 4.3.1 upgrade notes ([#241](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/241)) ([46ceecf](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/46ceecf5da569a805466dae049b8b9d3fac4998c))


### CI

* **deps:** stop Dependabot pip updates on the hash locks and add make refresh-locks ([#231](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/231)) ([9207a80](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/9207a80561eaf587806c6e01d86bc253e673795c))

## [4.3.0](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/compare/v4.2.0...v4.3.0) (2026-11-23)


### Added

* **cli:** redesign the terminal output of run, compare and doctor ([#225](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/225)) ([c8ce196](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/c8ce196c24a616b131c2db1c9bea80d6cf8e219b))
* **gitpage:** put the hero text beside the globe and add the sample card ([#224](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/224)) ([c3c2688](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/c3c268804668a7f96b3d43b81642e961ac34c968))
* **parsers:** read GitLab Security Reports as scan evidence ([#212](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/212)) ([ea252ee](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/ea252eeb9eb05449d0e134ea3f7ecf27d18f8446))
* **report:** give summary.html, the docs site and the CLI the project page identity ([#214](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/214)) ([4dd5350](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/4dd5350f061be47a0975f91d58ebdab0e887cc2d))
* **report:** open report.md with the verdict and what to produce ([#226](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/226)) ([feea370](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/feea370a5e04b13be0a43a6ab58d223c7a0973c6))
* **report:** redesign summary.html with a section bar, control map and grouped gaps ([#227](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/227)) ([61d1986](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/61d19864e1acbbc987694bf1c64f3ff4a608976e))


### Fixed

* **action:** harden the Action and reusable workflow and keep failed-run bundles ([#193](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/193)) ([171b1e5](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/171b1e584b58e1bfb9039d6299edf875397422bd))
* **catalogs:** match opt-in catalogs and profiles to current upstream sources ([#194](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/194)) ([cce87a4](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/cce87a4270a7b77d5af38118d4dc83d98e271643))
* **deps:** move the hash locks to pydantic 2.14.3 ([#220](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/220)) ([3c88ec2](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/3c88ec27ae9bd824dd64de3e234737dad80949c6))
* **deps:** refresh the hash locks past the certifi, uv, virtualenv, filelock and opentelemetry-api advisories ([#205](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/205)) ([e9303f5](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/e9303f5d99d93e8e40d66d3a841ec6b9c57941b4))
* **docker:** move the base image to the current python:3.12-slim-bookworm digest ([#222](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/222)) ([7144176](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/7144176abe176abb2c6bceb99f135eb6dcd01f26))
* **oscal:** drop the uuid from catalog controls so the export validates ([#210](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/210)) ([2b0adb5](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/2b0adb510661cc6b30d8f4186db783568f6e6a81))
* **parsers:** judge scanner results by what the scanner reported ([#192](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/192)) ([90e14d6](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/90e14d6acd98660e5f9b844f2028250e16779be4))


### Documentation

* add a getting-started guide and a troubleshooting page ([#221](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/221)) ([89d71e9](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/89d71e94422e01baa41710819a2af59e5df0867a))
* **gitpage:** correct the landing page facts and fix no-JS, print, mobile and accessibility ([#207](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/207)) ([d13cc29](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/d13cc297b63bb25283114342a8993270060b6fe6))
* group the site by task in tabs and rebuild the home page ([#223](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/223)) ([0e623d9](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/0e623d9aac5ffbaf827c24cf0ee8038e33490b73))
* make the reference docs and CLI help say what the tool does today ([#206](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/206)) ([2a69924](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/2a6992457fa32f2278d96a7003cf34a374e55c32))
* shorten the README and move the reference into the docs site ([#229](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/229)) ([ca00ac5](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/ca00ac51cc67f667237fda8cc420dc2d533d933f))
* title the 4.3.0 upgrade notes and summarise them in the README ([#228](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/228)) ([5ce7679](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/5ce76798ee387a875d77cfac7769a7da57312175))


### CI

* pin ubuntu-24.04 and gate the PR sample like the publish job ([#191](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/191)) ([6a6001d](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/6a6001dacf157870ec3f37062151b1656d0a341e))
* **publish:** rehearse the publish workflow on a branch dispatch ([#213](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/213)) ([9152945](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/9152945fb76aa666d1c3a893e7d8819526691515))

## [4.2.0](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/compare/v4.1.4...v4.2.0) (2026-10-16)


### Fixed

* **cli:** clearer messages, safer edge cases and accurate help and docs ([#185](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/185)) ([7c6c6f0](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/7c6c6f0692bc2ee9c954121f493d401460078e02))
* **cli:** explain risk-weighted verdicts, refuse runs with no source, write portable error paths ([#184](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/184)) ([38bab49](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/38bab49850ac9aab6f0152687c7e47d62201182f))
* **parsers:** refuse unknown keys in waivers and attestations instead of dropping them ([#182](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/182)) ([d65e047](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/d65e04734a9a668fc27a09fcf5f55eabd844828b))
* **vex:** apply consumed statements only to the products of this release ([#183](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/183)) ([f20b1d4](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/f20b1d48eb616c0b26709be666e54b9d15f3669a))


### Documentation

* bring the roadmap, ADR 0015 and limitations up to date with 4.x ([#180](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/180)) ([d196f3f](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/d196f3f898f874616f23d38383c2c3a993e4d823))
* show the OpenSSF Best Practices passing badge ([#178](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/178)) ([f6f299b](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/f6f299b1d761a8b899f51c73b215c1e93361670a))


### Chores

* **release:** point the reusable workflow examples at v4.2.0 ([#186](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/186)) ([e5e7470](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/e5e7470f537e8ccb8bda54c7e1bb5036288ede84))

## [4.1.4](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/compare/v4.1.3...v4.1.4) (2026-10-15)


### Fixed

* **action:** shorten the description so the Action can be listed on the Marketplace ([#176](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/176)) ([305f7e3](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/305f7e3a2a05f0b062c84e788630b1c8781539f4))


### Documentation

* add OpenWiki repository guide ([#171](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/171)) ([05d1316](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/05d1316924a97f6550dc680f923faef2044afb8c))
* keep OpenWiki update baseline reachable ([#173](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/173)) ([8ddffae](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/8ddffae3906215e155fc165721b91251fbd3d8f8))
* **limitations:** state that a passing record beside a failing one still meets the control ([#175](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/175)) ([6a42ac7](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/6a42ac75dd829e04b65bab7babb79fcebd2a5524))
* refresh OpenWiki page provenance from main ([#174](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/174)) ([744c2dc](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/744c2dc7ecb3cbebca9223e9c8a50053c7aa7148))

## [4.1.3](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/compare/v4.1.2...v4.1.3) (2026-10-14)


### Fixed

* **catalog:** refuse an empty --catalog and warn when a bare name shadows a local file ([#170](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/170)) ([4edc200](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/4edc200b2679707d4ffebebc710f7bfb2f88b231))
* low follow-ups from the 4.1.1 validation ([#167](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/167)) ([d0bfa0e](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/d0bfa0ec89d9958537156518f8937db5a86649fe))

## [4.1.2](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/compare/v4.1.1...v4.1.2) (2026-10-14)


### Fixed

* **cli:** exit 3 from run when none of the input directories exists ([#164](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/164)) ([9d43c0a](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/9d43c0a3ca2db2a65d82ce147b6958cd8c342139))

## [4.1.1](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/compare/v4.1.0...v4.1.1) (2026-10-14)


### Fixed

* **cli:** doctor, missing dependencies, enrich messages and bare catalog names ([#158](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/158)) ([c112e7d](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/c112e7d64d8fe9c19748ae9d8bfec2436b073be5))
* **oscal:** validate artifact URIs against RFC 3986 and keep control tokens stable ([#157](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/157)) ([1133bd5](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/1133bd5645a66e68ed729631242c2c0edfa01ab8))


### CI

* install tools and dependencies from hash-locked requirement files ([#160](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/160)) ([b28ac6d](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/b28ac6dcce38761e45c2d57b4412740c8969e493))

## [4.1.0](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/compare/v4.0.0...v4.1.0) (2026-10-12)


### Added

* **cli:** apply the recorded risk mode on enrich and count every KEV CVE ([#147](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/147)) ([79174f1](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/79174f1592a5f3a672ac2e0b1d47e7bb33c1d105))


### Fixed

* **collectors:** bind CI runs to the release commit and ignore the collector's own gap SARIF ([#151](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/151)) ([65d7ab8](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/65d7ab8a68796ef670218fdaf424f312329e13d7))
* **collectors:** count only head-bound latest approvals and read every page ([#143](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/143)) ([1b9d370](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/1b9d370a9a7df02839b5309a9fd1595b227ce37e))
* **exporters:** correct OSCAL ids, waiver listing, compare drift and GUAC labels ([#152](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/152)) ([1452da4](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/1452da49329da2ec5516d018d5b98042fa749675))
* make the conftest threshold override work and correct post-4.0.0 docs ([#144](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/144)) ([066c2f0](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/066c2f0d1a9e22e4e1d54b66d840e330b1f059d7))
* **normalizers:** stop unfinished runs, waivers and Scorecard from reading as passing ([#148](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/148)) ([6bb0015](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/6bb00151569ee7702a67e98c50abf0df44dbdad0))
* **parsers:** bound YAML alias expansion and report directory links ([#149](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/149)) ([f083fff](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/f083fffb0ed1342f5655fa8871d7e2ed610ed0df))
* **parsers:** record hostile input files as collection errors instead of aborting the run ([#145](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/145)) ([efd3fde](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/efd3fde86191248af5c4e8e531ab33fd8a5cb1f0))
* **vex:** scope waivers to the CVEs they cover and make output reproducible ([#142](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/142)) ([f5f5997](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/f5f59979c99574bd816fe16f19da0a6cb6f5bf16))


### Documentation

* correct documentation that the code and workflows contradict ([#150](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/150)) ([4d1a5df](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/4d1a5dfda9e7f0589e4c1f11d753158736b6fdbc))


### CI

* **release:** fail publication on an sdist rebuild mismatch ([#140](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/140)) ([5c2096b](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/5c2096b5e93b3db4393d7809d44fb872fd12c0c7))
* **release:** stop release-please from rewriting the reusable workflow file ([#154](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/154)) ([995ffe5](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/995ffe58827368e1c6093301dc5617ff20f198ff))
* **release:** title GitHub Releases with the project name and tag ([#153](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/153)) ([c48ff39](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/c48ff39fbb9f8c95c070ff84e1fa0531acfdcd40))

## [4.0.0](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/compare/v3.2.0...v4.0.0) (2026-10-09)


### ⚠ BREAKING CHANGES

* newly generated bundles have different structural digests because SBOM metadata and catalog bytes changed (the sample moves from 861b285d... to e859f475...); existing bundles keep their own pins. Under --json-logs, schema, oscal, compare --format json, doctor --json and plugins print event objects instead of the raw document. verify --expected rejects a pin that is not a SHA-256 digest with exit 3. CRA and FedRAMP profile metadata keys changed. See docs/evidence-profile-migration.md.

### Added

* complete evidence contracts and source-backed profiles ([#138](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/138)) ([51dd52c](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/51dd52c4c350b8dc10e22a87ffbc7df3368999f5))

## [3.2.0](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/compare/v3.1.0...v3.2.0) (2026-10-04)


### Added

* **cli:** list artifacts that no parser claimed ([#129](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/129)) ([89aa5b2](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/89aa5b2eff0941061c2e513f9c0b2f919b33650d))
* **parsers:** read Croissant dataset metadata as training-data lineage ([#126](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/126)) ([70eeaeb](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/70eeaeb9cc42a52ca38ef4494d909977000e913c))
* **parsers:** read Inspect eval logs as AI safety evaluations ([#127](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/127)) ([6b80f31](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/6b80f319050b87c4b5ecd3caeb209664f9b470d7))
* **parsers:** read promptfoo eval output as AI safety evaluations ([#128](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/128)) ([3c75a05](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/3c75a05fea66994c01b56151bfa7b54fbe384982))


### Fixed

* **cli:** name a rejected option value in one line ([#123](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/123)) ([3fbe509](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/3fbe5095fbdbf066342c60c698676ed86f387755))
* **controls:** name failed evidence in the control rationale ([#135](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/135)) ([3c5ce9b](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/3c5ce9b61d140a0daaee0aad4454705dc284123d))
* **parsers:** count promptfoo assertions once and stop treating ungraded runs as passed ([#133](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/133)) ([78c4e20](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/78c4e2066df438d7b809454e8664ebc9a0acd3af))
* **parsers:** keep Croissant versions, language-tagged names and placeholder licenses honest ([#132](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/132)) ([7eab063](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/7eab06379a1e543295357bd9e9eedb75385c5197))
* **parsers:** keep every Inspect epoch reducer and the resolved headline ([#134](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/134)) ([6d33ade](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/6d33ade0173e8f098483c9a8485f659d37d7af52))
* **report:** escape raw HTML and link syntax in untrusted text in report.md ([#136](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/136)) ([3595936](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/35959360d067e83e8a23694254d177d2c13fb40b))


### Documentation

* **adr:** record the NIST CSF 2.0 crosswalk for the built-in catalogs ([#125](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/125)) ([84027e2](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/84027e26c2c75112d22fa477dff991d491b6419c))
* **rollback:** describe the reproducible sdist and the Linux rebuild it needs ([#137](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/137)) ([8a9820a](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/8a9820a759fbbe423fc274f4c24c094d823c3ac4))


### Build

* **release:** make the sdist byte-reproducible ([#122](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/122)) ([68c407f](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/68c407f97abc50f923ff13331dbf07826e6e1a98))

## [3.1.0](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/compare/v3.0.1...v3.1.0) (2026-09-24)


### Added

* **action:** report control counts and write a job summary ([#116](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/116)) ([e83cd38](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/e83cd3812dcb689994e535c837bf606d1ba52954))
* **cli:** export unmet controls as SARIF 2.1.0 ([#117](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/117)) ([931ddb7](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/931ddb7b14a37f255cf69ec79fe6da09ae6d9d11))
* **policies:** Rego checks for expired waivers and unmitigated KEV CVEs ([#118](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/118)) ([0246fa9](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/0246fa93945b393b9a5ed41e19a61e352c59ad2a))


### Fixed

* **sarif:** percent-encode the bundle path in the result location ([#120](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/120)) ([d3ed887](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/d3ed887b5b2f8790ac1668e3002cb467f0299271))


### CI

* **action:** run the action on a real runner and document the attest recipe ([#121](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/121)) ([e04be39](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/e04be395e1f2ff4b99599061f0e6a150bcff6e10))
* **release:** pin docker/metadata-action to the v6.2.0 release ([#113](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/113)) ([d51f709](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/d51f709959f67ad46f913f2a2e66c1afa8909ad6))

## [3.0.1](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/compare/v3.0.0...v3.0.1) (2026-09-24)


### Fixed

* **release:** generate the SBOM without asking setup-python for a pip cache ([#114](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/114)) ([6c4f170](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/6c4f170c5f725bf0233ab7b08e588fb3bce77e76))


### Documentation

* say that the optional API has no authentication, and how to run it ([#112](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/112)) ([cb22724](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/cb22724da4be2e6d3a57007be596c7dde42f7b23))

## [3.0.0](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/compare/v2.5.1...v3.0.0) (2026-09-24)


### ⚠ BREAKING CHANGES

* **bundle:** `bundle_version` moves from 1.0.0 to 2.1.0 and `catalog` is always present, so a validator pinned to the 1.0.0 schema rejects new bundles. `bundle_version` is part of the structural hash, so digests pinned for `verify --expected` must be regenerated. Read `collection_errors` with a default.
* **cli:** `collect --output` writes `{"evidence": [...], "collection_errors": [...]}` instead of a bare list. `evaluate` still reads the old format.
* **cli:** usage errors, rejected option values and missing input paths exit 3 instead of 2, and `exceptions validate` exits 3 instead of 1 for a missing file.
* **controls:** a catalog whose `controls` list is empty is refused instead of evaluating to `ready`.
* **api:** `/docs` and `/openapi.json` are off by default. Set `SDLC_EVIDENCE_API_DOCS=1` or pass `expose_docs=True` to serve them.
* `vex`, `guac`, `statement`, `enrich` and `oscal` now exit 3 instead of 2 for a missing or malformed input. Callers branching on `2` after those commands must switch to `3`; callers branching on non-zero are unaffected. See "Migrating to 3.0.0" in the README.

### Added

* **compare:** flag EPSS model drift between two bundles ([#101](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/101)) ([a528f9d](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/a528f9d128038a4d923d0e6cec66b6e683e31a6d))
* in-toto SVR end to end, and stop dropping unmodelled predicates ([#99](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/99)) ([b7cdb76](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/b7cdb76bac9873a2ac58956fd48a63b483becb2a))
* one exit code for every input error, and rationales humans can read ([#97](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/97)) ([fc14174](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/fc14174de509f6fc3d07ab61cf52412b4c26d59a))
* **parsers:** ingest in-toto release attestations ([#98](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/98)) ([59b21c6](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/59b21c63aac8be29a9624674be3f7f188cb34022))
* **parsers:** ingest PyPI (PEP 740) and npm registry attestations ([#100](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/100)) ([0a6363b](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/0a6363b4c470a9baada834d9c40f352a3182bcbf))
* **parsers:** read native Trivy JSON, splitting findings by result class ([#102](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/102)) ([bc94353](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/bc94353c0b67f86fec189049aa73d74261cd9ff1))


### Fixed

* **api:** serve the interactive docs and the OpenAPI document only on request ([8b2cbe2](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/8b2cbe250f1410e700e9599bf89a2b59571702a1))
* **application:** report evidence anchored to another release instead of certifying with it ([8b2cbe2](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/8b2cbe250f1410e700e9599bf89a2b59571702a1))
* **bundle:** record unreadable inputs and the catalog behind every verdict ([8b2cbe2](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/8b2cbe250f1410e700e9599bf89a2b59571702a1))
* **cli:** carry collection errors from collect to evaluate, and reach the same verdict as run ([8b2cbe2](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/8b2cbe250f1410e700e9599bf89a2b59571702a1))
* **cli:** exit 3 for usage errors and missing input paths on every command ([8b2cbe2](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/8b2cbe250f1410e700e9599bf89a2b59571702a1))
* **cli:** name the file when a bundle cannot be read ([8b2cbe2](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/8b2cbe250f1410e700e9599bf89a2b59571702a1))
* **collectors:** contain a malformed or hostile artifact to its own file instead of ending the run ([8b2cbe2](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/8b2cbe250f1410e700e9599bf89a2b59571702a1))
* **collectors:** walk overlapping artifact directories once instead of collecting nested files twice ([8b2cbe2](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/8b2cbe250f1410e700e9599bf89a2b59571702a1))
* **controls:** budget rationale text in characters, so a long rationale no longer stops run before it writes its reports ([8b2cbe2](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/8b2cbe250f1410e700e9599bf89a2b59571702a1))
* **controls:** refuse a catalog with no controls, and warn when a catalog path falls back to a packaged catalog ([8b2cbe2](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/8b2cbe250f1410e700e9599bf89a2b59571702a1))
* **exporters:** escape untrusted strings in HTML and Markdown, and write the report set atomically ([8b2cbe2](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/8b2cbe250f1410e700e9599bf89a2b59571702a1))
* **exporters:** stop presenting a declared claim as tool provenance in the HTML summary ([8b2cbe2](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/8b2cbe250f1410e700e9599bf89a2b59571702a1))
* **intelligence:** degrade on a corrupt EPSS or KEV feed as documented ([8b2cbe2](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/8b2cbe250f1410e700e9599bf89a2b59571702a1))
* **junit:** stop counting a report with no executed tests as a passing test run ([8b2cbe2](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/8b2cbe250f1410e700e9599bf89a2b59571702a1))
* make evidence and waiver ids unique, and make exceptions validate and list agree with the engine ([8b2cbe2](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/8b2cbe250f1410e700e9599bf89a2b59571702a1))
* **parsers:** score OSV severity from CVSS v3 vectors ([#111](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/111)) ([f8f3e97](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/f8f3e97b0e3f3c5a8d5e1c70d300349ae19ca340))
* **parsers:** stop dropping evidence from multi-Statement files, multi-run SARIF, nested CycloneDX components and corrupt JSON ([8b2cbe2](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/8b2cbe250f1410e700e9599bf89a2b59571702a1))
* **parsers:** stop labelling GitHub's attestations API response as npm ([8b2cbe2](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/8b2cbe250f1410e700e9599bf89a2b59571702a1))
* **release:** stop release-please proposing 2.4.0 after the history rewrite ([#109](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/109)) ([f6d3412](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/f6d3412cc6a1a7ab68040e76464f274661135a7c))
* strip local paths through --artifact-root, including symlinks and decorated scanner targets ([8b2cbe2](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/8b2cbe250f1410e700e9599bf89a2b59571702a1))


### Documentation

* add a release rollback runbook, document the identifiers a bundle repeats, list every shipped evidence type, and bring the 3.0.0 migration notes up to date ([8b2cbe2](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/8b2cbe250f1410e700e9599bf89a2b59571702a1))


### CI

* **release:** generate the SBOM outside the job that signs the release, and pass the dispatch tag through the environment ([8b2cbe2](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/8b2cbe250f1410e700e9599bf89a2b59571702a1))

## [2.5.1](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/compare/v2.5.0...v2.5.1) (2026-08-06)


### Changed

* make the advertised 25 MB input cap actually hold, and stop silent flag typos ([#95](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/95)) ([df01925](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/df01925c356c2932e9c653a99017153f7d08091c))

## [2.5.0](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/compare/v2.4.0...v2.5.0) (2026-08-06)


### Added

* waivers that actually work — expose them in the Action, and stop losing rejected ones ([#93](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/93)) ([16b7371](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/16b7371e33013fba15680c5b77ac9305eae8bcee))

## [2.4.0](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/compare/v2.3.0...v2.4.0) (2026-08-06)


### Fixed

* silent evidence loss, crash-vs-verdict exit codes, and unreachable catalogs ([#90](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/90)) ([a19e1d3](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/a19e1d3eedb66651f7810e200167024c87e2cbba))


### Chores

* **parsers:** drop the unused build-level prefix constant ([#92](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/92)) ([a19a6f2](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/a19a6f2cd2b77e84a113893f616c1faba33d2700))

## [2.3.0](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/compare/v2.2.0...v2.3.0) (2026-08-05)


### Added

* **parsers:** recognize SLSA v1.2 Source Track VSAs ([#81](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/81)) ([224cc22](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/224cc220f2272cf4506d8bd2571120eb542828b1))


### Fixed

* collection resilience, honest risk claims, and the exit-code contract ([#88](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/88)) ([8966fdd](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/8966fdda6313bcb5fc39bc8aeaffdc1083ee5b66))

## [2.2.0](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/compare/v2.1.0...v2.2.0) (2026-06-25)


### Added

* **devex:** publish pre-commit hooks for the collector CLI ([#78](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/78)) ([66d74d1](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/66d74d1f07d2d1868d80bf6e1a9f0893fc189ee7))
* **intelligence:** record the EPSS model version on enriched evidence ([#73](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/73)) ([1b74d81](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/1b74d81b16034b2a33acd01468c960e9b8db0df4))
* **profiles:** emit the full CRA Article 14 reporting timeline ([#77](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/77)) ([3ede662](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/3ede662ce4dd583ecf19d747b90f25181ee0c8bd))
* **sbom:** detect SPDX 3.0 and surface AI/Dataset/Security profile counts ([#76](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/76)) ([b5c5a05](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/b5c5a05427c24b2a4185951cba141925c9b83357))
* **sbom:** surface CycloneDX 1.6/1.7 ML-BOM, CBOM, and attestation objects ([#75](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/75)) ([fa8a4ce](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/fa8a4ce9acdb922839486df4597e5723e3ae58a3))
* **schema:** publish a stable, self-describing EvidenceBundle JSON Schema ([#79](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/79)) ([4cc92bb](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/4cc92bbc0f24d4ab603f03c38b7c7814f72f994a))

## [2.1.0](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/compare/v2.0.6...v2.1.0) (2026-06-23)


### Added

* **catalog:** add OpenSSF OSPS Baseline catalog ([#71](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/71)) ([6ee72c5](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/6ee72c5f1e6044b5c66b7bede931d635c2d1b35c))
* **parsers:** ingest GitHub Artifact Attestations (SLSA build provenance) ([#69](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/69)) ([874dd9b](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/874dd9be7b1ab8063b8706cff529e41f4ba73cc2))
* **parsers:** ingest SLSA Verification Summary Attestations (VSA) ([#65](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/65)) ([5ebf065](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/5ebf065a935ceed31ec26d3b6b65ff2b20b0a376))
* **sbom:** check CISA 2025 Minimum Elements on SBOM evidence ([#72](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/72)) ([3fb47eb](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/3fb47eb3bc74ffc69859532c5b21c35e9bc4263a))


### Documentation

* **catalog:** refresh AI catalog to OWASP LLM Top 10 2025 numbering ([#70](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/70)) ([29f58fc](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/29f58fcdd81327095cbeb3f31b8795f644395941))

## [2.0.6](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/compare/v2.0.5...v2.0.6) (2026-06-17)


### Fixed

* pre-public hardening — CI scan permissions, Action refs, doc accuracy ([#64](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/64)) ([64abe48](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/64abe48cdbe515cab04db2d44abc3b2c7e361471))


### Documentation

* **readme:** accuracy pass for v2.0.5 (version-agnostic note + complete CLI inventory) ([#55](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/55)) ([e2a81c8](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/e2a81c814801ed5385e2ba3a21c276fde92ba552))


### CI

* **release:** version-consistency gate + ADR-0013 (release versioning) ([#59](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/59)) ([307e48d](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/307e48d6f4a5eb7fae5507ae7d2114bf9f8a676e))

## [Unreleased]

## [2.0.5](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/compare/v2.0.4...v2.0.5) (2026-05-25)


### Fixed

* **release:** stop publishing releases with placeholder notes ([#52](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/52)) ([6b1b8b6](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/6b1b8b6781baab41cb3f6b48da2bd93e61180109))

## [2.0.4](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/compare/v2.0.3...v2.0.4) (2026-05-25)


### Fixed

* **release:** release-please must create non-draft releases (so the tag is created) ([#45](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/45)) ([77e3a06](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/77e3a062fc2c7292299e6c57039f29a91b2443fa))


### Documentation

* consistency pass for v2.0.x (5 cosmetic fixes) ([#49](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/49)) ([af2b27f](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/af2b27fd3cb65b75f5d3af575e1db227e8c431e3))
* **guac:** publish GUAC integration guide + tighten internal ignores ([#51](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/51)) ([45b42a3](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/45b42a345692257c5d2b709e15dee032b0c8c844))


### CI

* **scorecard:** use SCORECARD_READ_TOKEN for the Branch-Protection check ([#48](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/48)) ([9d744d6](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/9d744d632633aede25ab4ffa81382ba1f47f8753))

## [2.0.3](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/compare/v2.0.2...v2.0.3) (2026-05-20)


### Fixed

* **ci:** repair policy-tests (Rego rego.v1 + Kyverno pattern) and skip Snyk on dependabot ([#40](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/40)) ([1373b63](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/1373b630a60f8ad518a6a307465aac3aa404fd0b))


### CI

* **release:** full-name draft releases with editorial template ([#42](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/42)) ([5ae4d70](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/5ae4d70e964961a018191eb4647ed5f1f1946f6c))

## [2.0.2](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/compare/v2.0.1...v2.0.2) (2026-05-20)


### Fixed

* **security:** remediate code-scanning findings ([#38](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/38)) ([b93062e](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/b93062e3e0a1d7ad1e9547901b3bd8667a92169f))

## [2.0.1](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/compare/v2.0.0...v2.0.1) (2026-05-20)


### Documentation

* **release:** add v2.0.0 release notes source file ([174ca8b](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/174ca8b0cdba547fe334b48548f18d0451f04272))


### CI

* **release-please:** authenticate with a GitHub App token ([#32](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/32)) ([c010845](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/c010845e8da1e1f9d0257a2e23f8f0d2b443bb83))
* standardize and harden GitHub Actions workflows ([#30](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/issues/30)) ([86e635e](https://github.com/lucashgrifoni/Secure-SDLC-Evidence-Collector/commit/86e635e0d956f998b36b1db876b741eff13cd466))

## [2.0.0] - 2026-05-19

> Tier 6 cut. First public release of the project. The whole change set is
> additive against the v1.x evidence schema: pipelines that produced
> v1.2.x bundles can move to 2.0 without changing their artifacts and
> see the new fields appear as opt-in extras.

### Added

#### Standards alignment (Sprint 1 / Phase A — T6.1, T6.2, T6.3, T6.4)

- **CycloneDX 1.7 (ECMA-424 2nd Ed.) parser.** `parsers/sbom.py`
  reads `metadata.lifecycles[]` into
  `evidence.metadata.lifecycle_phases` and surfaces
  `vulnerabilities[*].analysis` inline VEX through to the OpenVEX
  exporter. Backward-compatible with 1.5 and 1.6.
- **OSV / OSV-Scanner native parser.** New `parsers/osv.py` consumes
  both the OSV-Scanner `results[]` envelope and a single OSV
  vulnerability record. Auto-detected by `LocalArtifactCollector`
  via `_looks_like_osv`. Ecosystem list lands in
  `evidence.metadata.ecosystems`. OSV-Scanner SARIF was already
  classified as `sca_scan` by the SARIF driver token map.
- **in-toto Statement v1 predicate-type variants.**
  `sdlc-evidence statement --predicate-type witness|evidence-bundle|slsa-provenance`
  emits the same in-toto envelope under three different
  `predicateType` URIs. ADR-0007. Round-trip safe through DSSE.
- **SSDF 1.2 opt-in catalog** (`catalog-ssdf-1.2.yaml`). Refines
  PS.3 to require both SBOM and `artifact_attestation`; adds the
  new PW.6 control for build-process hardening. Default catalog
  stays on SSDF 1.1.
- **Reproducible wheel gate (T6.C4).** Promoted from Sprint 5 to
  Sprint 1 so the gate is in place before v2.0 lands.
  `publish-pypi.yml` pins `SOURCE_DATE_EPOCH` from the tag commit and
  rebuilds the wheel a second time, failing the workflow if the
  SHA-256 drifts. sdist is checked as a warning only (gzip-header
  drift is upstream tooling).

#### AI evidence track (Sprint 2 / Phase B — T6.5)

- **Five new evidence types.** `model_card`,
  `prompt_injection_test_result`, `ai_safety_eval`,
  `mcp_tool_inventory`, `ai_training_data_lineage`. Added to
  `EvidenceType` without bumping `schema_version`.
- **Three new `SubjectType` values.** `ai_model`, `ai_agent`,
  `ai_dataset`.
- **Three new parsers.** `parsers/garak.py` (JSON-Lines garak
  report with `init`, `digest`, `attempt` records),
  `parsers/lm_eval.py` (lm-evaluation-harness JSON; model id from
  `model_args.pretrained` → `model` → `model_name`), and
  `parsers/model_card.py` (Hugging Face Hub frontmatter +
  Google Model Card Toolkit).
- **AI catalog** (`catalog-ai.yaml`). Ten controls mapped to
  SP 800-218A practices, OWASP LLM Top 10, and OWASP Agentic
  Top 10. Opt-in via `--catalog`.
- **Auto-detect in `LocalArtifactCollector`.** Filename + content
  sniffing routes `*.garak.json[l]`, `*.lm-eval.json`, and
  `model-card.json` to the right parser.
- **`docs/ai-evidence.md`** explains how to instrument an AI
  release and what the bundle records.
- **ADR-0008** documents the schema-stable, opt-in design and the
  framework crosswalk.

#### Risk-weighted verdict + multi-VEX + reachability (Sprint 3 / Phase C — T6.6, T6.7, §3.2)

- **`--risk-mode epss-weighted`.** Opt-in flag on
  `sdlc-evidence run`. Re-derives `release_status` using the
  EPSS / KEV signal already in the bundle: KEV with
  `known_ransomware` forces NOT_READY, any exploitable CVE
  downgrades to at least CONDITIONAL, otherwise the base verdict
  is preserved. Only downgrades, never upgrades. New
  `Summary.risk_assessment` block records the rationale; absent
  when the mode is off. ADR-0009.
- **Multi-VEX consumer.** `sdlc-evidence vex --consume <file>`
  ingests OpenVEX, CycloneDX VEX, and CSAF, merges them with the
  bundle-derived statements under a `--policy first-wins|last-wins|fail`
  choice. SPDX VEX is intentionally deferred to v2.1 (low industry
  adoption today).
- **Optional `Reachability` field on `NormalizedEvidence`.**
  Records the upstream verdict from CodeQL reachability / Endor
  Labs / Semgrep Pro / manual review. Status canonicalised to
  `reachable | not_reachable | unknown`; method canonicalised to
  `data_flow | function_call | manual_review`. Risk-weighted mode
  honours `not_reachable` (CVE removed from exploitable count);
  `unknown` and `reachable` keep the signal so a missing tool
  cannot silently suppress risk. ADR-0010.
- **Structural-hash stability preserved.** `application/integrity.py`
  strips `risk_assessment: null` and `reachability: null` before
  hashing so pre-T6.6 / pre-§3.2 bundles continue to hash
  identically when the new features are off.

#### Regulatory + graph (Sprint 4 / Phase D — T6.8, T6.9)

- **Regulatory profiles.** `sdlc-evidence run --profile cra-2026`
  annotates each evidence with `metadata.cra.exploitation_status`
  (mapped from KEV / EPSS) and `metadata.cra.disclosure_deadline`
  (24h from release timestamp), and
  `--profile fedramp-20x` stamps `metadata.fedramp.retention_years = 10`.
  ADR-0011.
- **FedRAMP 20x KSI catalog** (`catalog-fedramp-20x-ksi.yaml`).
  Ten controls covering the KSI Low + Moderate baselines the
  collector can satisfy with existing evidence types. Continuous
  monitoring KSIs that require telemetry the collector does not
  ingest are deliberately omitted.
- **GUAC adapter** (`sdlc-evidence guac`). Translates the bundle
  into a `guac-collect` v1.0 container (`exporters/guac.py`) that
  `guacone collect files` ingests in one shot. ADR-0012. The
  watch daemon (continuous webhooks → delta bundles) is deferred
  to v2.1 — documented in `docs/limitations.md §17`.

#### Community + adoption (Sprint 5 / Phase E)

- **Reusable GitHub Actions workflow.**
  `.github/workflows/reusable-evidence-collection.yml` accepts
  application / repo / release-id / catalog / risk-mode / profile
  inputs and uploads the bundle as an artifact. One `uses:` line
  drops the collector into any pipeline.
- **GitLab CI template.**
  `examples/gitlab-ci/secure-sdlc-evidence.yml` exposes a
  `.secure-sdlc-evidence` job class with the same inputs.
- **Devcontainer + Codespaces.**
  `.devcontainer/devcontainer.json` plus a `postCreate.sh` script
  that installs the project, cosign, syft, trivy, and conftest in
  a Python 3.12 base image. `gh codespaces create` is now a
  zero-config onboarding path.
- **`docs/comparison.md`.** Honest crosswalk against Chainguard
  Enforce, Scribe Trust Hub, GUAC, Kusari Trustify, Lineaje,
  OpenSSF Scorecard, and Snyk / Mend / Sonatype. Calls out
  "honesty check" cases where another tool is better for a
  specific job.

#### Public-launch enablement (Sprint 6)

- **`docs/program/PUBLICATION-RUNBOOK.md`.** Seven phases with
  exact `gh` / `git` / `cosign` commands, rollback table, and
  done criteria for the v2.0.0 cut.
- **`docs/program/openssf-bestpractices-answers.md`.** Pre-drafted
  answers for every non-obvious bestpractices.dev question at the
  Passing tier so the self-assessment is a copy-paste exercise
  for the maintainer.

### Changed

- `Summary` gained `risk_assessment: RiskAssessment | None`,
  `NormalizedEvidence` gained `reachability: Reachability | None`,
  and `EvidenceType` / `SubjectType` gained the AI values. All
  additions are additive and default-`None`; consumers that did
  not opt in see the same JSON shape they saw under v1.2.
- `application/integrity.py` now drops `reachability: null` and
  `summary.risk_assessment: null` before hashing, preserving
  byte-stability for pre-v2.0 bundles.
- `cli/commands/run.py` learned `--risk-mode`,
  `--epss-percentile-threshold`, and `--profile` flags.
- `cli/commands/vex.py` learned `--consume` (repeatable) and
  `--policy`.

### Fixed

- `.gitignore` now ignores `.venv-*/` so the
  `.venv-publication-check/` scratch env used by the local
  pre-publication gate stops appearing as untracked.

### Security

- New CycloneDX 1.7 inline VEX consumption respects existing
  waiver precedence: explicit `EvidenceException` always wins
  over any inline analysis (documented in `exporters/vex.py`).
- Multi-VEX merger does NOT validate the consumed file's
  signature — `docs/limitations.md §16` makes that explicit so
  pipelines that need authenticity verify the signature before
  invoking `vex --consume`.
- `Reachability.status == "unknown"` is treated as "could be
  exploitable" by `--risk-mode epss-weighted` so a missing
  reachability tool cannot silently suppress risk.

### Migration notes (v1.2 → v2.0)

- **Schema version unchanged.** No code change is required for
  consumers that already accepted v1.2 bundles.
- **New optional fields appear as `null` when not opted-in.**
  Strict consumers that key off `Summary.risk_assessment` or
  `NormalizedEvidence.reachability` should treat `null` as "the
  feature was not engaged"; the structural hash gate strips the
  nulls so deterministic verification still works.
- **CLI surface is additive.** `--risk-mode`, `--profile`, and
  `vex --consume` / `--policy` are new flags; defaults keep the
  v1.2 behaviour.
- **AI catalog is opt-in.** Pipelines that do not ship AI
  artifacts see no change.

### Sprint 0 / v1.2 preparatory docs (carried over)

- **Governance + contributor ladder (T6.C3).** New `GOVERNANCE.md`
  documenting the BDFL decision model honestly (single maintainer
  today; tie-break rule pre-staged for the next maintainer), new
  `MAINTAINERS.md` with the active roster + security contact + how to
  reach the maintainer, and a "How to become a maintainer" section
  added to `CONTRIBUTING.md`. Prerequisite for the OpenSSF Best
  Practices Badge Silver tier (future) and for the GitHub Secure Open
  Source Fund application narrative.
- **Rego + Kyverno policy snippets (T6.C5).** New
  `policies/rego/release-ready.rego` (with `release-ready_test.rego`
  cases) and `policies/kyverno/require-evidence.yaml`. New CI gate at
  `.github/workflows/policy-tests.yml` runs `conftest test` and
  `kyverno apply --policy` on every push / PR so the snippets stay
  consumable end-to-end. Closes the "what do I do with this JSON"
  question for OPA / Kyverno operators consuming the bundle at
  admission time.
- **MATURITY_STATUS** refreshed with Tier 5 + Tier 6 progress and a
  detailed change-log entry for 2026-05-18 and 2026-05-19.

## [1.2.0] - Unreleased (superseded by 2.0.0)

> This version was prepared in code but never tagged; the work below shipped
> as part of the `2.0.0` public release.

### Added

#### 2026-05-18 — Tier 5: evidence enrichment + supply-chain alignment

- **EPSS + CISA KEV enrichment** (`sdlc-evidence enrich`). New
  `evidence_collector.intelligence` package loads the public EPSS feed
  (FIRST.org, CSV or .csv.gz) and the CISA KEV catalog and attaches a
  compact `vulnerability_intelligence` summary to every evidence record
  that carries CVE ids. Air-gap friendly: no network in the CLI; users
  point at local feed files. SARIF and CycloneDX parsers now extract
  CVE ids into a new `evidence[*].cve_ids` field.
- **OpenVEX 0.2.0 export** (`sdlc-evidence vex`). Emits one OpenVEX
  statement per CVE, mapping bundle exceptions to `not_affected` with
  justification, KEV-listed CVEs to `affected` with action statement,
  and the rest to `under_investigation`. Document `@id` is a UUIDv5
  over (application, repository, release_id, commit_sha) so the file
  is deterministic across runs.
- **OSCAL Assessment Results export** (`sdlc-evidence oscal --kind
  assessment-results`). Renders the bundle's `ControlEvaluation` list
  as an OSCAL 1.1.2 `assessment-results` document — the FedRAMP 20x
  machine-readable shape. UUIDs are stable UUIDv5 across runs.
- **in-toto Statement v1 wrapper** (`sdlc-evidence statement`).
  Wraps the bundle as an in-toto Statement with a project-specific
  predicateType, deterministic UUIDv5 subject name, and an optional
  unsigned DSSE envelope ready for `cosign sign-blob`. Makes the
  bundle natively consumable by Sigstore, GUAC, Kyverno, and OPA
  Gatekeeper without bespoke envelope code.

### Fixed

#### 2026-05-17 — cross-OS structural-SHA stability

- **`normalize_bundle` now POSIX-normalizes `evidence[*].raw.artifact_path`
  before hashing.** Previously the helper trusted whatever separator the
  host had baked into the bundle, so Windows runs produced a different
  structural SHA-256 than Linux runs for the same inputs. The fix
  changes only the hash-time view; the bundle written to disk still
  records native separators. New unit tests
  (`tests/unit/test_integrity.py`) lock the cross-OS behaviour directly,
  and the `test_sample_release_bundle_sha256_snapshot` integration test
  now passes `artifact_root=repo_root` so paths are recorded relative to
  the repo (not absolute, which would still be runner-specific).
- **Snapshot fixture bumped**
  (`tests/fixtures/sample_release_snapshot.sha256`) from
  `34f3025e3791…` to `a42920b3b7b5…` (cross-OS fix on 2026-05-17),
  then to `5e1498cdfdca…` on 2026-05-18 because the
  `mixed-line-ending` pre-commit hook renormalized four sample-release
  input fixtures from CRLF to LF, changing their SHA-256 (which is
  carried into `bundle.json` as `evidence[*].raw.integrity_hash`).
  The current digest is identical on Windows and Linux.

### Added

#### 2026-05-10 — post-publication hardening pass

- **`sdlc-evidence verify` command.** Re-normalizes a `bundle.json`
  and recomputes the structural SHA-256 to validate bundle integrity
  on the consumer side, returning exit code 0 on match and 2 on
  drift. Complements `compare` (semantic diff) with a deterministic
  integrity gate suitable for download-and-verify flows.
- **`classification.confidence` field on each `Evidence`.** Promotes
  the implicit confidence signal in `evidence[*].rationale` (high
  when the SARIF driver name matches the known classification map,
  low when it falls back to `sast_scan`) to a first-class bundle
  field so downstream consumers can filter or weight evidence by
  confidence without parsing free-text rationale.
- **Deterministic bundle snapshot test**
  (`tests/integration/test_bundle_snapshot.py`). Locks the structural
  SHA-256 of the canonical `examples/sample_release` bundle into a
  versioned fixture; any change to parsers, normalizers, scoring or
  the canonical JSON encoder breaks the snapshot explicitly and
  forces an intentional snapshot update.
- **`step-security/harden-runner` on every workflow job.** All
  `.github/workflows/*.yml` jobs start by enabling
  `step-security/harden-runner` in `audit` mode, so runner egress is
  recorded and a future `block` policy is one diff away.
- **ADR-0006 — CLI command modularization** documenting the split of
  `cli/main.py` into `cli/commands/*.py` with the `register(app)`
  pattern.

#### 2026-05-05 — maturity/higiene rodada

- **Cross-OS determinism gate.** `github-ci-cd.yml` now produces the
  sample bundle on a `windows-latest` runner in addition to
  `ubuntu-latest`, and a new `cross-os-determinism` job re-validates
  the normalize-then-SHA-256 invariant across both. The promise in
  `docs/limitations.md §8` ("Linux and Windows should produce the
  same bundle") is now machine-checked instead of human-checked.
- **SARIF classification calibration suite**
  (`tests/unit/test_classification_calibration.py`, 25 tests) that
  locks down the documented FP/FN behaviour from
  `docs/limitations.md §2`.
- **Behaviour test coverage on the four lowest-coverage modules**:
  `test_compare.py` (11 tests), `test_gitlab_collector.py` (15
  tests), `test_jinja.py` (7 tests), `test_cli_more_commands.py`
  (10 tests). Total coverage 77.39 % → **86.38 %** (above the 85 %
  maturity target); test count 143 → **211**.
- **`examples/sample_release/exceptions/`** fixture demonstrating
  `sdlc-evidence exceptions validate / list` against a real
  schema-valid waiver, scoped to a different release context so the
  canonical sample bundle stays `ready 13/13`.
- **Pre-release runbook**
  (`docs/program/release-runbook.md`) and
  **post-release verification script**
  (`scripts/verify-release.sh`) automating cosign verify-blob,
  slsa-verifier, GHCR verify, attestation download and PyPI
  fresh-venv smoke.
- **Tier 4 surface coverage in `THREAT_MODEL.md`**: new STRIDE rows
  for the FastAPI read-only API, plugin entry-point system and
  OSCAL exporter (Section 2.5).

### Changed

#### 2026-05-10 — post-publication hardening pass

- **CLI split.** `cli/main.py` (811 LOC, 11 commands and helpers in
  one file) was split into `cli/commands/{run, collect, evaluate,
  bundle, controls, compare, oscal, plugins, schema, doctor,
  exceptions, verify}.py` and shared helpers moved to `cli/_render.py`,
  `cli/_logging.py`, `cli/_exit_codes.py`. The `sdlc-evidence`
  entrypoint, flag names, exit codes, output streams and event names
  are unchanged. Verified by the existing `test_cli.py` and
  `test_cli_more_commands.py` suites.
- **Coverage gate raised from `--cov-fail-under=70` to `80`.** The
  project has been operating at ~86 % since the 2026-05-05 maturity
  pass; the previous floor only protected against a 16-point
  regression and did not encode the actual quality bar.
- **Reconciled headline numbers.** README badges (`tests-227`,
  `coverage-87%`), `docs/MATURITY_STATUS.md` headline table and
  `docs/release-readiness.md` "Last local validation pass" all carry
  the same baseline: 227 tests, 87.43 % line + branch coverage.

#### 2026-05-05 — maturity/higiene rodada

- **`parsers/junit.py`**: moved the `# nosemgrep:
  python.lang.security.use-defused-xml.use-defused-xml` suppression
  to the line where the `from xml.etree.ElementTree import (...)`
  statement actually starts so Semgrep stops reporting the two
  type-only / exception-only stdlib imports. The actual XML
  parsing remains delegated to `defusedxml`; this is a comment
  placement fix, not a behaviour change. Verified clean with
  `semgrep scan --config p/security-audit --config p/secrets` (148
  rules, 0 findings).
- **All third-party action `uses:` are now SHA-pinned with version
  comment.** The 6 actions previously on tag pin
  (`actions/attest-build-provenance@v1`, `actions/deploy-pages@v4`,
  `actions/download-artifact@v4`, `actions/upload-pages-artifact`
  bumped from v4 to v5 and SHA-pinned in the same diff,
  `sigstore/cosign-installer@v3`, `softprops/action-gh-release@v2`)
  were converted using SHAs resolved via
  `gh api repos/<owner>/<repo>/commits/<tag>`. Two structural
  exceptions remain documented:
  `slsa-framework/slsa-github-generator/.../v2.0.0` (reusable
  workflow contract requires tag pin) and
  `pypa/gh-action-pypi-publish@release/v1` (Trusted-Publisher
  pattern). Inventory: `docs/program/actions-pinning-inventory.md`.
- **`THREAT_MODEL.md` 2.6 supply-chain row** corrected to acknowledge
  the two structural pin exceptions, with pointer to the dossier.
- **Dependabot HOLD list resolved**: 2 PRs merged
  (`actions/upload-pages-artifact@v5`, `docker/login-action@v4`),
  4 closed via `@dependabot ignore this major version` with
  rationale (mutmut 3 dropped Windows native support; release-please
  v5 / attest-build-provenance v4 / codeql-action v4 are major
  bumps deferred until the first signed public release establishes
  a baseline).
- **README "Roadmap > Planned" renamed to "Considered for future
  versions"** with explicit "open ideas, not commitments" framing.

### Documentation

#### 2026-05-10 — post-publication hardening pass

- **`docs/adr/0006-cli-command-modularization.md`** added documenting
  the why, the trade-offs (more files in exchange for module-level
  testability and review locality) and the migration of helpers.
- Reconciled README badges (`tests-227`, `coverage-87%`),
  `docs/MATURITY_STATUS.md` headline numbers and
  `docs/release-readiness.md` "Last local validation pass" to a
  single source of truth: 227 tests, 87.43 % line + branch coverage.

#### 2026-05-05 — maturity/higiene rodada

- Refreshed `docs/release-readiness.md` "Last local validation pass"
  to record the 2026-05-05 maturity rodada: ruff/format/mypy/pytest
  green, actionlint clean, gitleaks/pip-audit/Trivy clean, **bandit
  clean (0 issues across 3697 LOC)**, **semgrep clean (148 rules)**,
  sample release `ready` 13/13, sample without attestations
  `not_ready` with the four expected missing critical controls and
  exit code 2 by design. Docker daemon not active in this pass —
  remains a release-time dependency.
- Refreshed `docs/traceability.md` to "Last refreshed: 2026-05-05"
  and added a "Refresh notes — 2026-05-05" section documenting
  exactly which scenarios were re-driven this round (sample positive
  ready 13/13, sample negative not_ready 6 missing exit code 2,
  `compare` 0 deltas, `oscal` and `schema` exports, **all 7
  `examples/labs/*` re-evaluated against committed artifacts with
  the same `not_ready` outcomes documented in §3-§4**, fresh
  `pip install -e .` smoke run in a clean venv) and which were
  inherited (live SCM with token, Docker build).
- Reconciled `docs/MATURITY_STATUS.md` headline numbers with the
  observed baseline: coverage `77.5 %` → **`86.38 %`** (above the
  85 % target), added bandit / semgrep rows, set the SHA-pinning
  row to "full SHA except 2 documented structural exceptions",
  rewrote the "External actions still required" table with honest
  2026-05-05 status (repo private, PyPI absent, no branch
  protection, no Discussions, GHAS off, Scorecard not yet run),
  added 2026-05-05 change-log entries.

## [1.1.0] — 2026-05-05

First release that carries the Tier 1–4 maturity work that landed on
`main` after `v1.0.1` (commits `040a153`, `a537074`, `4a59c74`, `1f84619`).
The bundle schema, CLI flags, GitHub Action input/output contract, and
environment variables remain backwards-compatible with `1.0.x`.

### Added

- **Tier 1 — externally visible quality signals.** OpenSSF Scorecard and
  native CodeQL workflows; expanded `pre-commit` config covering Gitleaks,
  actionlint and hygiene hooks; structural-determinism gate that re-runs
  the sample pipeline and compares normalized SHA-256; `sdlc-evidence
  doctor` health check command (`--json` output for CI).
- **Tier 2 — supply-chain hardening configured in `publish-pypi.yml`.** SLSA
  Build Level 3 provenance via `slsa-github-generator`; collector
  self-SBOM (CycloneDX) signed with cosign; multi-arch container
  (amd64 + arm64) pushed to `ghcr.io`, signed keyless with cosign and
  attested with a syft-generated SBOM; weekly mutation testing workflow
  with `mutmut`; global `--json-logs` flag (also `SDLC_JSON_LOGS=1`)
  emitting NDJSON.
- **Tier 3 — product maturity.** Five ADRs under `docs/adr/` covering
  Pydantic v2, deterministic JSON, Typer, evidence-first design, and
  catalog override; public `THREAT_MODEL.md` (STRIDE per component,
  residual risks, supply-chain section); Hypothesis property tests for
  JUnit attribute fuzzing, SARIF severity classification and scoring
  monotonicity; `mkdocs-material` technical site published at `/docs/`
  of the GitHub Pages deploy; CI matrix Python 3.12 and 3.13.
- **Tier 4 — scale and community.** Plugin entry-point groups
  (`evidence_collector.parsers`, `evidence_collector.collectors`) with
  discovery API and `sdlc-evidence plugins` CLI; optional FastAPI
  read-only surface under the `[api]` extra (`/healthz`, `/version`,
  `/schema`, `/catalog`, `/plugins`); `sdlc-evidence oscal` exporter
  rendering the catalog as an OSCAL 1.1.x Catalog document; issue
  labels synced via `labels.yml` workflow and daily stale cleanup;
  `release-please` workflow seeded for conventional-commit releases.

### Changed

- **Repository identity.** Homepage, Issues, Source, Docker image
  source, GitHub Action install fallback, CONTRIBUTING clone URL,
  CODEOWNERS, Dependabot reviewers, Issue Template links and the
  publish-pypi.yml Trusted Publisher comment now all point to
  `lucashgrifoni/Secure-SDLC-Evidence-Collector` (the actual remote)
  instead of the legacy mixed-case `LucasGrifoni/secure-sdlc-evidence-collector`.
- **Modern license metadata in `pyproject.toml`.** Replaced the
  deprecated `license = { text = "Apache-2.0" }` table and the
  `License :: OSI Approved :: Apache Software License` classifier with
  a SPDX `license = "Apache-2.0"` expression and a `license-files =
  ["LICENSE"]` entry. `LICENSE` itself is now the canonical full
  Apache-2.0 text so GitHub detects the license as Apache-2.0 instead
  of `Other`.
- **CI lint scope.** `github-ci-cd.yml` and the Makefile `lint` /
  `format` targets now include `scripts/` so helper scripts stay under
  the same Ruff quality gate as `src/` and `tests/`.
- **README badges and roadmap.** Tests/coverage badges updated to
  reflect the current local baseline (143 tests, 77.39% coverage).
- **Documentation honesty.** README, `docs/index.md`,
  `docs/release-readiness.md`, `docs/MATURITY_STATUS.md` and
  `CHANGELOG.md` now distinguish *configured* (workflow exists),
  *locally validated* (gate ran), *remotely validated* (CI run linked)
  and *published / verified* (release asset and signature). Cosign /
  SLSA / PyPI / GHCR claims are downgraded to "configured" until the
  first signed `v1.1.0` release exists.
- **`docs/release-readiness.md`** points to the stricter
  [public repository readiness gate](./docs/publication-readiness.md),
  targeted at 2026-06-05.
- **`mkdocs.yml` nav** now includes `docs/publication-readiness.md`
  and `docs/plugins.md` (previously off the nav).
- **Self-release dogfood bundle** regenerated against the corrected
  `lucashgrifoni/Secure-SDLC-Evidence-Collector` repository name.

### Fixed

- **Dockerfile `HEALTHCHECK`.** Lightweight liveness probe runs
  `sdlc-evidence --version`.
- **`scripts/scrub_lab_artifacts.py`** reformatted to satisfy
  `ruff format --check` once `scripts/` joined the lint targets.

### Pending external actions for publication (tracked outside this changelog)

- Make repository public; enable Discussions, branch protection on
  `main`, code scanning, and secret scanning.
- Create `secure-sdlc-evidence-collector` on PyPI and configure the
  Trusted Publisher (owner `lucashgrifoni`, repo
  `Secure-SDLC-Evidence-Collector`, workflow `publish-pypi.yml`,
  environment `pypi`).
- Create the GitHub `pypi` environment.
- Until those are done, `publish-pypi.yml` will run quality, build and
  release-bundle but the `publish-pypi` and `publish-container` jobs
  will short-circuit on missing prerequisites. No claim of "published
  on PyPI" or "image signed in GHCR" can be made yet.

## [1.0.1] — 2026-05-04

Maturity polish on top of 1.0.0. No behavioural changes to the bundle
schema, CLI surface, or GitHub Action contract.

### Added

- **PyPI publishing job** in `publish-pypi.yml` using OIDC trusted publisher
  (no long-lived `PYPI_API_TOKEN`); gated to `refs/tags/v*` pushes and
  the `pypi` GitHub environment.
- **Schema dogfood step** in `github-ci-cd.yml`: every CI run now exports
  the bundle JSON Schema and validates the freshly generated sample
  bundle against it with `jsonschema`. Closes the self-attesting loop.
- **Targeted parser tests** for `parsers/exception.py` and
  `parsers/junit.py`: invalid ISO datetimes, unsupported datetime
  types, non-mapping `scope`, malformed/empty XML, legacy `skip`
  attribute, single `<testsuite>` root with malformed numeric
  attributes (exercises the `_parse_int` / `_parse_float` fallbacks).
- **Hardened security CI** (`security-ci-cd.yml`): Snyk Code, CodeQL,
  Trivy (vuln + misconfig + secrets), Dependency Review, Gitleaks,
  actionlint, Harden-Runner egress audit, and pinning third-party
  actions by immutable commit SHA with a trailing semantic-tag comment.

### Changed

- README badges now reflect the real numbers (123 tests passing,
  ~78% line+branch coverage) instead of the stale 1.0.0 figures.
- Repository now ships a top-level `.gitattributes` enforcing LF for
  text files. Stops Windows clones from emitting CRLF→LF warnings on
  the GitPage assets and ensures shell scripts and workflows stay
  Linux-compatible.

### Removed

- `.github/workflows/dependabot.yml` — that file was a misplaced
  template; the active Dependabot configuration lives at
  `.github/dependabot.yml`, where GitHub expects it.

## [1.0.0] — 2026-04-23

First stable release. The bundle schema, CLI surface, GitHub Action
inputs/outputs, and environment variables defined here are stable —
breaking them requires a major version bump.

### Added

- **GitLab / GitLab CI collector** mirroring the GitHub adapter
  (`GitLabCollector`) with MR approvals (incl. "last approval after
  last commit") and pipeline metadata. Reads `GITLAB_TOKEN` from the
  environment; never logs it.
- **OWASP SAMM secondary framework** mapped into the default control
  catalog (SAMM-DESIGN-TA-1, SAMM-IMPL-SB-2, SAMM-VERIF-ST-1)
  alongside NIST SSDF and org-internal controls.
- **DAST as first-class evidence** via the OWASP ZAP JSON parser and
  the new `dast_scan` type wired into SAMM-VERIF-ST-1.
- **Bundle comparison** command: `sdlc-evidence compare before.json
  after.json` returns coverage/confidence/status deltas and
  per-control improvements, regressions, additions, and removals
  (rendered as a Rich table or JSON via `--format json`).
- **JSON Schema export**: `sdlc-evidence schema --output schema.json`
  emits the canonical `EvidenceBundle` schema so third-party tools can
  validate bundles without importing Pydantic.
- **Exception subcommands**: `sdlc-evidence exceptions validate FILE`
  and `sdlc-evidence exceptions list DIR` for ops workflows around
  waivers.
- **Release workflow** (`.github/workflows/publish-pypi.yml`) that runs all
  quality gates, builds wheel + sdist, produces the release evidence
  bundle, signs the artifacts and the bundle keyless with
  `cosign`+Sigstore, and publishes a GitHub Release carrying
  signatures, certificates, the bundle, the report, and the summary.
- **OSS governance files**: `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`,
  `SECURITY.md`, `CODEOWNERS`, Dependabot config for Python / GitHub
  Actions / Docker, and GitHub issue + PR templates.

### Changed

- Control catalog expanded from 10 to 13 controls.
- `sample_release` fixture grew a ZAP baseline report and a SAMM-aware
  documentation table.
- `self_release` fixture attests DAST as not-applicable (CLI has no
  HTTP surface) so SAMM-VERIF-ST-1 stays fully met under dogfood.

### Fixed

- CLI now forces UTF-8 on `stdout`/`stderr` at startup, so Rich's
  Unicode separators render correctly on Windows consoles without
  requiring `PYTHONIOENCODING=utf-8`. The `sdlc-evidence` console script
  points at the wrapper that applies this, so both `sdlc-evidence` and
  `python -m evidence_collector.cli.main` behave identically.

### Security

- Release artifacts are now signed keyless with cosign; public
  verification recipes live in `SECURITY.md`.
- Dependabot configured for weekly pip / Actions / Docker updates.

## [0.1.0] — 2026-04-23

### Added

- Initial MVP release.
- Canonical Pydantic v2 domain model: `Application`, `ReleaseContext`,
  `EvidenceSource`, `RawEvidenceRef`, `NormalizedEvidence`,
  `ControlDefinition`, `ControlEvaluation`, `Gap`, `Summary`,
  `EvidenceBundle` (schema version `1.0.0`).
- Parsers: SARIF, CycloneDX & SPDX SBOM, JUnit XML, YAML/JSON
  attestations, OWASP ZAP JSON, with a 25 MB safety cap and SHA-256
  integrity hashing per artifact.
- Normalizers that classify SARIF into `sast_scan`, `sca_scan`,
  `secrets_scan` by tool name, and build canonical evidence for SBOM,
  JUnit, ZAP, attestations, PR metadata, and GitHub Actions workflow
  runs.
- Local artifact collector walking `--artifacts-dir`,
  `--attestations-dir`, and `--exceptions-dir` directories.
- GitHub collector over `httpx` for PR approvals (including "last
  approval after last commit" verification) and workflow-run metadata.
- 10-control Secure SDLC catalog mapped to NIST SSDF and org-internal
  IDs, overridable via `--catalog`.
- Control evaluation engine with `met` / `partial` / `missing` /
  `waived` outcomes, explicit rationales, and structured gaps.
- Scoring engine: coverage score, confidence score, release-status
  rules driven by gap criticality.
- Exporters: deterministic `bundle.json`, Jinja2-rendered `report.md`,
  and `summary.html`.
- Typer CLI with `run` / `collect` / `evaluate` / `bundle` /
  `controls` subcommands and `--fail-on` release-gate semantics.
- Time-bound waiver (exception) workflow with scope and expiry.
- Sample release fixture (`examples/sample_release/`) and self-release
  dogfood (`examples/self_release/`).
- Test suite (unit + integration) and GitHub Actions CI pipeline.
