# Research and constraints

Research date: 2026-08-28 (the initial survey is dated inline where it is cited; the V3.5.0
b16 retarget was checked 2026-12-21). Local target: 7 Days to Die dedicated V3.5.0 (b16),
Unity Mono (the pinned build; see [POLICY.md](POLICY.md)). The `7dtd-engine-research`
narratives under Local evidence now include the **V3.5.0** regenerable dumps
(`il/netpackages-v3.5.0/`, `il/dedi-complete-v3.5.0/`, `il/full-v3.5.0/`), the V3.4.0 set,
the V3.3.0 set, the earlier V3.2.0 set, and the V3.1.0 set (`il/netpackages-v3.1.0/` and
siblings); older narrative text was produced against V3.0.1 (b4). Phase 1 still re-verifies
every surface against the pinned build before any hook is written, but the build delta risk
is partially de-risked.

## Findings

1. Valve recommends authoritative servers that control state and validate position and other
   gameplay state. Steam game bans require publisher access and game integration; a community
   server mod cannot issue publisher game bans. Local kick/ban policy is the realistic boundary.
2. Steam requires clear notice and understandable reasons when players are excluded. Evidence IDs,
   operator review, and appeal metadata are product requirements, not optional polish.
3. Harmony supports prefix, postfix, transpiler, finalizer, and reverse patches. Runtime security
   hooks should prefer prefixes/postfixes on exact methods. Transpilers add compatibility risk and
   are excluded from the initial anti-cheat design.
4. Server-side behavioral research supports time-series and multi-signal analysis, but reported
   false-positive rates remain material. Statistical aim/bot models must not directly ban players.
5. Security logging guidance emphasizes consistent event data, tamper resistance, restricted
   sensitive data, secure transport, and avoiding alert fatigue. The evidence design follows that.
6. This installed server exposes lifecycle hooks through `ModEvents`, including player login,
   join, spawn, disconnect, save, entity kill, game message, and chat events.
7. The installed assembly also exposes EAC authorization/encryption types and `NetPackageEAC`.
   Server Guard will not patch or emulate them. A code mod runs with EAC disabled in this workspace.
8. The V3 protocol includes authoritative processing surfaces for movement, damage, inventory,
   transaction, wire, teleport, player, and entity packages. Exact hook viability must be verified
   from metadata and smoke tests for every supported game build.
9. The V3.5.0 netpackage census (194 types, 190 registered ids,
   `il/netpackages-v3.5.0/INDEX.md`) names the seams: `NetPackageDamageEntity` and
   `NetPackageRangeCheckDamageEntity` are the two damage paths;
   `NetPackageEntityPosAndRot`/`RelPosAndRot`/`EntityPhysics`/`PlayerStats` carry movement;
   `NetPackageEntityTeleport` (client) vs `NetPackageTeleportPlayer` (server) split the
   teleport story; `NetPackageEntityAddExpServer` and `NetPackageEntitySetSkillLevelServer`
   are the client-pushed progression seams; `NetPackageConsoleCmdClient/Server` are the
   console seams; `NetPackageSetBlock`, `NetPackageWireActions`,
   `NetPackageExplosionInitiate`, and `NetPackageRequestToSpawnEntity` are the world/entity
   seams. Two V3.3.0 changes cut the inventory seam set, and V3.4.0 and V3.5.0 leave that
   cut in place. The transactional-inventory layer remains removed (`NetPackageInventoryTransactionRequest/Response`,
   `NetPackageInventoryDataRequest/Response`, `TransactionalInventory`, `InventoryTransaction`,
   `InventoryManager`), and `NetPackagePlayerInventory` now carries whole-container
   `ItemStackGrid` blobs for the inventory, bag, and equipment. The lock request/response
   pair is replaced by one server-authoritative `NetPackageLockTarget` with `LockChannel`
   and `WorldObjectType`. Every detector's declared seam in `tools/detector_spec.yaml`
   cites these candidates; Phase 1 verifies them. The census delta from V3.2.0 (195 types)
   removes six packages and adds three, among them the sign pair
   `NetPackageSingleSignData` and `NetPackageSignDelete` (finding 10). V3.4.0 adds the two
   drone recovery packages and shifts every id above 46 by +2 (finding 12). V3.5.0 adds no
   package and changes no registration order, so the V3.4.0 table measured from a live join
   (`workspace/outputs/wire/netpackage-ids-v3.4.0.json`) still describes the registry and the
   V3.5.0 file-order probe is byte-identical. The ids are inherited from that measured table
   rather than re-measured on a live V3.5.0 join, because the client on this host is still
   V3.4.0 b10. A mod assembly adding a `NetPackage` subclass still shifts every id after it,
   so each numeric id stays scoped to the stock build and mod stack it was measured on.
10. Sign libraries have no server-side write authorization. `NetPackageSingleSignData`
    carries a `libraryId`, a length, and a `SignData` blob; `ProcessPackage` calls
    `SignDataManager.ProcessSignReceived`, which never reads `Sender`, and
    `StorePlayerSignBlob` checks only that the id parses as a player id. A client can write
    a new guid, or overwrite an existing guid, in another player's library with any sharing
    value, and the server persists it to that player's `.signs` file and relays it. The
    join download (`SendSignDataToClient`) serializes every player library, private ones
    included, and ignores `sharing`, so those bytes reach every client regardless of the
    stock UI gates. Deletion is ownership-checked; `sharing` is client-enforced only. There
    is no audit trail and no analytics event for signs. `protocol.sign_library` in
    `tools/detector_spec.yaml` records this as an observe-only detector candidate; the
    download exposure is stock behavior to report to operators, not an action guard can
    reject.
11. The stock dedicated server is wired to emit telemetry off-host. `Services.Analytics` adds
    `player_death` (inventory, position, biome, POI id and name, party locations),
    `quest_added`, `quest_removed`, and `quest_progression` to `server_start` and
    `player_join_server` (schema 3), over HTTPS POST `/analytics/v1/batch` through
    `BhvrAnalyticsMS`; there is no managed opt-out. The send sites are decoded; a live
    transmission was not observed. The only endpoint literal in the dedicated install's
    `data.unity3d` is a development host, so the release endpoint host is not decoded. This
    is stock server egress, not guard egress: guard writes evidence locally, and its operator
    alert sink is a separate opt-in.
12. Drone recovery is a new client-triggered server path, and the request carries the
    target player id. `NetPackageDroneRecoveryRequest` (body `i32 playerId`, `string
    actionId`) reaches `DroneManager.RecoverDroneForPlayer`, which scans the active and
    unloaded drone lists for that player id, teleports the drone to the player's head
    minus the forward vector, and triggers a save. `ProcessPackage` resolves the id from
    the package body and never compares it with `Sender`; `actionId` is unread. The
    response carries `playerId` and `droneId` and is sent with range 192 and no client
    selector, so it is a broadcast, and each client that holds the drone re-owns it. A
    stock client sends its own id from the drone dialog action, so a request naming
    another player is an impossible-by-construction transition on state the requester
    does not own. `protocol.drone_recovery` records this as an observe-only detector
    candidate (Phase 4). The package layout and path are unchanged at V3.5.0. The
    recovery cost (two list scans and a save per request) is a Phase 1 cost-class
    measurement, not a measured exploitable rate.
13. V3.5.0 is a platform and bug-fix release with deltas a server mod can observe.
    `NetPackageAddRemoveBuff` gained a trailing `instigatorItemName` string after the
    existing vector (set by `MinEventActionAddBuff` from the applied item's XML name,
    stored in `BuffValue.InstigatorItemName`, and used for `CauseOfDeathItemId`), and
    `EntityBuffs.AddBuff`/`AddBuffNetwork` gained the matching string parameter. A b10 and
    b16 peer disagree on the declared payload length and the reader throws
    `InvalidDataException` and disconnects, so the change is breaking between builds.
    Handshake strings move to `1 3.50.16`, `V.3.50.16`, and `V 3.5.0`, and the version
    authorizer rejects a V3.4.0 minor peer. Chunk regeneration diagnostics were reworked:
    `ChunkCluster.ChunkState` and the timestamp dictionaries are gone,
    `UpdateRegenerationDiagnostic` writes per-cluster state and a monitor timestamp,
    `ChunkManager.DetermineChunksToLoad` no longer writes per-chunk timestamps from the
    server streaming tick path, and `ChunkProviderGenerateWorld` adds per-chunk diagnostic
    start/end writes. `ConsoleCmdLogFellThroughWorldDebugInfo` is replaced by
    `ConsoleCmdLogChunkGenerationDebugInfo` (`lcg`, `ftw` survives as a subcommand), and
    error logs move to `Log.Exception(ex, message, subsystem, SdtdErrorCodes)`.
    `EntityAlive.DamageEntity` is unchanged, save format versions are unchanged, and the
    dedicated server does not load the new `Kraken` platform backend.

## Where findings landed

Each finding is implemented in the design contract section named below, so new evidence
updates the owning document, not just this one:

| Finding | Owning document section |
|---|---|
| 1 (publisher game bans) | POLICY.md → Action set |
| 2 (notice and reasons) | PRIVACY.md; POLICY.md → Roles and appeals |
| 3 (prefix/postfix over transpilers) | ARCHITECTURE.md → Hook policy |
| 4 (statistical models) | POLICY.md -> Severity; SIGNALS.md -> Behavioral residuals |
| 5 (logging guidance) | ARCHITECTURE.md → Evidence model |
| 6 (ModEvents surface) | ARCHITECTURE.md → Hook policy |
| 7 (EAC types) | THREAT_MODEL.md → Out of scope; SECURITY.md → Out of scope |
| 8 (authoritative processing surfaces) | TODO.md → Phase 1; TEST_PLAN.md → Layer 3 |
| 9 (V3.5.0 census names the seams) | DETECTORS.md → seam fields; tools/detector_spec.yaml; TODO.md → Phase 1 |
| 10 (sign library write authorization) | DETECTORS.md → `protocol.sign_library`; tools/detector_spec.yaml; TODO.md → Phase 4 |
| 11 (stock telemetry egress) | PRIVACY.md -> Stock game telemetry; OPERATIONS.md -> Egress |
| 12 (drone recovery request) | DETECTORS.md -> `protocol.drone_recovery`; tools/detector_spec.yaml; TODO.md -> Phase 4 |
| 13 (V3.5.0 wire and diagnostics deltas) | DETECTORS.md -> `protocol.malformed`; tools/detector_spec.yaml; this file |

## Community landscape (surveyed 2026-07-21)

Existing server-side tools, what they detect, and how they respond:

| Tool | Approach | Anti-cheat surface | Response model |
|---|---|---|---|
| [CSMM](https://docs.csmm.app/) + [CPM](https://docs.csmm.app/en/prismacore/cpmsettings) | Web manager + server mod (PrismaCore) | Flying by trigger height, godmode/spectator by admin level, damage threshold (default 5000), level-jump detection, location tracker | Configurable command per detection (kick/ban/etc.), admin-level exemptions |
| [Botman](https://botman.nz/features) | External bot driving telnet | Teleport and duping detection from telnet logs, inventory blacklist for new players, movement/inventory logging with replay | Timeout (50 km skyward), exile/prison zones, automatic ban for teleport hackers |
| [ServerTools](https://github.com/dmustanger/7dtd-ServerTools) | Server mod | Fly/no-clip, speed, spectator, godmode, invalid items/stacks/buffs, dupe log, infinite ammo, player stats, family-share accounts, damage threshold, X-ray screen blackout | Automatic ban on most detectors, configurable kick/alert, strike-based jail system |
| [NAIWAZI-AntiCheat](https://github.com/Naiwazi/NAIWAZI-AntiCheat) | Server mod, Harmony + packet validation | 12 categories: inventory/container contraband, godmode, invisibility, stack overflow, block/entity damage anomalies, mass block removal, attribute/skill/damage anomalies | Ban, warn, or destroy item; fly detection shipped disabled as experimental |
| [Dedicated Server anti-cheating](https://www.nexusmods.com/7daystodie/mods/10298) | Server mod, closed feature bundle | 66 modules: packet inspection, server-side damage verification, fly/speed/noclip/god, range mining, stack/dupe checks, spawn limits, chat spoofing, territory protection | Blocking and bans per module |
| [Taco Anti Cheat](https://7daystodiemods.com/taco-anti-cheat/) | Server mod, hardening only | Randomizes debug/creative/kill command names per boot, strips admin items from creative menu | Prevention, no detection |
| [Multiplayer Anticheat](https://www.nexusmods.com/7daystodie/mods/3212) | XML-only (EAC stays on) | Removes creative/spawn menu items, throttles enclosed vehicle speed, hardens loot/trader economy against dupers | Prevention, no detection |

Implications adopted into this design:

1. Every surveyed detector is a single-threshold trigger with an immediate response
   (ServerTools and Botman auto-ban on first fly/teleport detection). None separates
   observation from enforcement, so false-positive stories are common in their forums. The
   observe → correct → enforce ladder and two-independent-categories kick gate remain the
   main differentiator.
2. Admin-level exemptions (CPM) and fully-spawned checks (CPM flying fix) confirm the need
   for named context exemptions: spawn-in, teleport, admin, vehicle.
3. NAIWAZI shipping fly detection disabled as experimental, and Botman breaking when other
   mods swallow telnet teleport lines, both support pinning authoritative hooks over log
   scraping and failing open per detector.
4. Inventory contraband lists, family-share policy, and X-ray screen tricks are operator
   policy or client-visual mitigations, not integrity invariants; they stay out of scope.
5. No surveyed tool provides tamper-evident evidence, pseudonymization, appeal flow, or a
   false-positive regression corpus. These are unique value, keep them first-class.
6. Command-name hardening (Taco) is complementary and cheap; consider a config option that
   validates privileged commands at execution time (already Phase 4) rather than renaming.

## Open research questions

These questions block or downgrade specific detectors; each is resolved by the Phase 1 surface
inventory against the pinned build, unless noted otherwise.

| Question | If unresolved | Resolved by |
|---|---|---|
| Is there a craft/recipe/workstation-queue seam the server can hook? | Craft detector degrades to unexplained-delta (Strong). The V3.3.0 census shows no craft package, and the transactional-inventory layer that could have covered craft is removed; whether the whole-container inventory blob gives craft attribution is the Phase 1 question | Phase 1, Phase 7 |
| Does any per-transaction inventory seam survive the removal of the transactional-inventory layer? | `inventory.replay` and `inventory.container_race` stay deferred and degrade to `inventory.delta` (Strong) | Phase 1, Phase 7 |
| Is there an authoritative trader price/currency decision point? | Trader detector degrades to unexplained-delta (Strong). The census shows `NetPackageTraderData` sync only, no price/currency transaction package | Phase 1, Phase 7 |
| Which client values does the vanilla server already validate or overwrite? | Duplicate validation, wrong authority class | Phase 1 |
| Does the movement envelope hold against server-authoritative state on the pinned build? | Movement stays Strong, never Hard | Phase 1, Phase 5 |
| Do `NetPackageDamageEntity` and `NetPackageRangeCheckDamageEntity` cover the same attack surface? | One path leaves a bypass | Phase 1, Phase 6 |
| Can vehicle physics-master limits be reconstructed server-side? | Vehicle signals stay Weak | Phase 5 |
| Which seams changed between V3.4.0 (b10) and V3.5.0 (b16)? | Hooks misresolve; fail-open limits the damage, coverage gaps remain. All 50 referenced packages keep their signatures; `NetPackageVehicleDataSync.ProcessPackage` changed body (113 to 108 IL), `NetPackageAddRemoveBuff` gained a wire field, and the non-package hook targets keep their IL counts | Phase 1 re-verification |

## Primary references

- Valve, [Steamworks anti-cheat and game bans](https://partner.steamgames.com/doc/features/anticheat)
- Valve, [Anti-Cheat Integration](https://partner.steamgames.com/doc/features/anticheat/vac_integration)
- Harmony, [Patching](https://harmony.pardeike.net/articles/patching.html)
- OWASP, [Logging Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html)
- OWASP, [Business Logic Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Business_Logic_Security_Cheat_Sheet.html)
- Kang et al., [Multimodal game bot detection using user behavioral characteristics](https://pmc.ncbi.nlm.nih.gov/articles/PMC4844581/)
- Mitterhofer, Kruegel, Kirda, Platzer, [Server-side bot detection in massively multiplayer online games](https://www.eurecom.fr/en/publication/2860) (IEEE Security & Privacy, 2009)
- Yeung and Lui, [Dynamic Bayesian approach for detecting cheats in multi-player online games](https://research.cuhk.edu.hk/en/publications/dynamic-bayesian-approach-for-detecting-cheats-in-multi-player-on-2/)

## Local evidence

- `../../7dtd-engine-research/il/netpackages-v3.5.0/INDEX.md`: V3.5.0 netpackage census (194 types, 190 registered ids) with read/write/process sizes; the seam source for `tools/detector_spec.yaml`.
- `../../7dtd-engine-research/workspace/outputs/wire/netpackage-ids-v3.4.0.json`: the id table measured from a live V3.4.0 join; the V3.5.0 registry is unchanged and its file-order probe is byte-identical.
- `../../7dtd-engine-research/docs/releases/changelog-3.5.0.md` and `../../7dtd-engine-research/workspace/outputs/diffs/v3.4.0-to-v3.5.0-20261221.md`: the V3.5.0 build delta.
- `../../7dtd-engine-research/docs/gameplay/signs.md`: player sign libraries, the three sharing modes, the delete matrix, and the `.signs`/`deletedSigns.dat` stores.
- `../../7dtd-engine-research/docs/network/protocol-packages.md`: per-package body catalog, including the V3.5.0 `NetPackageAddRemoveBuff` wire delta.
- `../../7dtd-engine-research/docs/admin/console-commands.md`: console registry, including the V3.5.0 `ConsoleCmdLogChunkGenerationDebugInfo` replacement.
- `../../7dtd-engine-research/docs/world/world-chunks.md` and `chunk-providers.md`: the V3.5.0 chunk regeneration and generation diagnostics rework.
- `../../7dtd-engine-research/docs/admin/server-lifecycle.md`: dedicated lifecycle and the analytics send sites.
- `../../7dtd-engine-research/docs/loop/managers.md`: `ModEvents` inventory.
- `../../7dtd-engine-research/docs/inventories/netpackages.md`: network package inventory and complexity.
- `../../7dtd-engine-research/docs/network/protocol-frames.md`: decoded movement and damage frame structure.
- `../../7dtd-engine-research/docs/inventories/gaps.md`: EAC and authoritative method surface inventory.
- `../AGENTS.md`: workspace EAC, runtime, build, and evidence constraints.

These local files are regenerable metadata narratives. No game assembly is copied into this project.
