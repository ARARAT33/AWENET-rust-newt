# AWENET `core/src/awenet.rs` — Line-by-line guide / Տող առ տող ուղեցույց

**Source blob:** `7c20b33692b8878acad4ede924762a56eab802fd` · **Physical lines:** 0  
**Purpose:** Protocol constants, node advertisements, resource metadata, contribution scoring, and an in-memory resource directory.

## Line map / Տողերի բացատրություն

| Lines | Հայերեն բացատրություն | English explanation |
|---|---|---|
| 1 | Մոդուլի փաստաթղթային մեկնաբանությունը սահմանում է, որ ֆայլը նկարագրում է AWENET-ի բաց ռեսուրսների և համատեղելիության պայմանագիրը։ | Module documentation states that this file defines AWENET's open-resource and compatibility contract. |
| 2 | Ներմուծում է AWE-ID տիպը՝ node/resource owner նույնականացնելու համար։ | Imports AWE-ID for identifying nodes and resource owners. |
| 3 | Ներմուծում է Serde serialization/deserialization derive-ները։ | Imports Serde serialization/deserialization traits. |
| 4 | Ներմուծում է `BTreeMap` և `BTreeSet`՝ դասավորված key-value պահոցների և capability հավաքածուների համար։ | Imports ordered maps and sets for deterministic key-value storage and capability collections. |
| 5 | Դատարկ բաժանարար տող։ | Blank separator. |
| 6–10 | Սահմանում է wire protocol-ի անունը և հիմնական սահմանաչափերը․ protocol string-ը `AWENET/1` է, major version-ը՝ 1, նվազագույն replica-ները՝ 3, alias-ի առավելագույն երկարությունը՝ 128, capability-ների առավելագույն քանակը՝ 64։ | Defines the wire protocol identifier and limits: protocol string `AWENET/1`, major version 1, minimum three replicas, alias length 128, and at most 64 capabilities. |
| 11 | Դատարկ տող։ | Blank separator. |
| 12–19 | Սահմանում է `ResourceOffer`՝ node-ի առաջարկած ռեսուրսները ներկայացնելու համար՝ պահեստավորում, օրական bandwidth, օրական compute, relay traffic և օրական online ժամեր։ Derive-ները ապահովում են default և serialization։ | Defines `ResourceOffer` for a node's advertised storage, daily bandwidth, daily compute, relay traffic, and online hours. Derives provide defaults and serialization. |
| 20–21 | Բացում է ResourceOffer-ի validation մեթոդը, որը վերադարձնում է հաջողություն կամ սխալի տեքստ։ | Opens ResourceOffer validation, returning success or an error string. |
| 22–24 | Մերժում է օրական 24-ից ավելի online ժամ առաջարկելը։ | Rejects offers claiming more than 24 online hours per day. |
| 25–31 | Ստուգում է, որ node-ը գոնե մեկ ռեսուրս է առաջարկում։ Եթե բոլոր հինգ չափումները զրո են, վերադարձնում է սխալ։ | Ensures the node offers at least one resource. If all five measures are zero, validation fails. |
| 32–35 | Վավեր առաջարկի դեպքում վերադարձնում է Ok և փակում մեթոդը/impl-ը։ | Returns Ok for a valid offer and closes the method/implementation. |
| 36 | Դատարկ տող։ | Blank separator. |
| 37–50 | Սահմանում է `Capability` enum-ը՝ Routing, Discovery, Storage, Relay, Compute, Browser, Messaging, Calls, Sites, Apps և Store հնարավորություններով։ Ord derive-ները թույլ են տալիս դասավորված BTreeSet-ում պահել։ | Defines the `Capability` enum: Routing, Discovery, Storage, Relay, Compute, Browser, Messaging, Calls, Sites, Apps, and Store. Ordering derives allow storage in a BTreeSet. |
| 51–52 | Բացում է wire protocol-ի համար capability անունը վերադարձնող մեթոդը։ | Opens the method that maps a capability to its wire-protocol name. |
| 53–65 | Match-ի յուրաքանչյուր ճյուղ enum variant-ը փոխակերպում է կայուն փոքրատառ տողի։ Այդ տողերը կարող են օգտագործվել JSON/API կամ protocol ներկայացման մեջ։ | Each match arm maps an enum variant to a stable lowercase string suitable for JSON/API or wire-protocol representation. |
| 66–68 | Փակում է մեթոդն ու impl-ը և ավելացնում բաժանարար տող։ | Closes the method and implementation, then separates the next type. |
| 69–77 | Սահմանում է `NodeAdvertisement`՝ node-ի protocol version, AWE-ID, capability set, ռեսուրսային առաջարկ, software name և version պահելու համար։ | Defines `NodeAdvertisement` with protocol version, AWE-ID, capability set, resource offer, software name, and software version. |
| 78–79 | Բացում է node advertisement-ի validation-ը։ | Opens validation for a node advertisement. |
| 80–82 | Մերժում է protocol string-ը, եթե այն ճշգրիտ չի համընկնում ընթացիկ `AWENET_PROTOCOL` արժեքին։ | Rejects a protocol string that does not exactly match the current `AWENET_PROTOCOL`. |
| 83–85 | Մերժում է 64-ից ավելի հայտարարված capability-ներ։ | Rejects advertisements with more than 64 capabilities. |
| 86–87 | Մնացած ստուգումը փոխանցում է ResourceOffer-ին և փակում validation-ը։ | Delegates remaining checks to ResourceOffer validation and closes the method. |
| 88–90 | `compatible_with`-ը ստուգում է, որ պահանջվող capability-ների ամբողջ բազմությունը node-ի capability-ների ենթաբազմություն է։ | `compatible_with` checks whether all required capabilities are contained in the node's capability set. |
| 91–92 | Փակում է NodeAdvertisement implementation-ը և բաժանում հաջորդ կառուցվածքից։ | Closes NodeAdvertisement implementation and separates the next structure. |
| 93–100 | Սահմանում է `NameBinding`՝ մարդու համար հարմար անունը կապելով resource ID-ի, owner AWE-ID-ի, revision համարի և secret flag-ի հետ։ | Defines `NameBinding`, binding a human-readable name to a resource ID, owner AWE-ID, revision, and secret flag. |
| 101–102 | Բացում է անվան վավերացման մեթոդը։ | Opens name validation. |
| 103–107 | Trim է անում անունը, մերժում է դատարկ, 128 բայթից երկար կամ control character պարունակող անունները։ Վավեր անունը թույլատրվում է։ | Trims the name and rejects empty names, names over 128 bytes, or names containing control characters. Valid names pass. |
| 108–110 | Փակում է NameBinding implementation-ը։ | Closes the NameBinding implementation. |
| 111–120 | Սահմանում է `ResourceDescriptor`՝ resource ID, owner, optional name, size, MIME type, replica count և optional access commitment պահելու համար։ | Defines `ResourceDescriptor` with resource ID, owner, optional name, size, MIME type, replica count, and optional access commitment. |
| 121–124 | `is_secret`-ը վերադարձնում է true, եթե descriptor-ում կա access commitment։ | `is_secret` returns true when the descriptor contains an access commitment. |
| 125–130 | `validate`-ը պահանջում է առնվազն երեք replica։ Քիչ replica ունենալու դեպքում վերադարձնում է սահմանաչափը նշող սխալ։ | `validate` requires at least three replicas and returns an explanatory error when the count is lower. |
| 131–135 | Եթե resource name-ը կա, ստուգում է, որ այն դատարկ չլինի և չանցնի 128 բայթը։ | If a resource name is present, checks that it is non-empty and no longer than 128 bytes. |
| 136–139 | Հաջողության դեպքում վերադարձնում է Ok և փակում descriptor-ի impl-ը։ | Returns Ok on success and closes the descriptor implementation. |
| 140–150 | Սահմանում է `ContributionReceipt`՝ node-ի AWE-ID-ը և չափված storage-byte-hours, relay bytes, bandwidth bytes, compute units, uptime minutes և հաշվետու ժամանակահատվածի Unix timestamps պահելու համար։ | Defines `ContributionReceipt` with node AWE-ID, measured storage-byte-hours, relay bytes, bandwidth bytes, compute units, uptime minutes, and Unix timestamps for the accounting period. |
| 151–152 | Բացում է ներդրման score հաշվարկող մեթոդը։ | Opens the contribution score calculation. |
| 153–158 | Գումարում է ռեսուրսների կշռված արժեքները saturating arithmetic-ով, որպեսզի integer overflow-ը չփոխի արժեքը wrap-around եղանակով։ Compute units-ը բազմապատկվում է 4-ով, uptime minutes-ը՝ 1024-ով։ | Adds weighted resource values using saturating arithmetic to avoid wrap-around on overflow. Compute units are weighted by 4 and uptime minutes by 1024. |
| 159–160 | Փակում է score մեթոդը և impl-ը։ | Closes the score method and implementation. |
| 161–165 | Սահմանում է `ContributionPolicy`՝ անվճար նվազագույն priority և առավելագույն priority սահմանելու համար։ | Defines `ContributionPolicy` with a free baseline priority and a maximum priority. |
| 166–173 | `Default` implementation-ը սահմանում է free priority = 1 և max priority = 100։ | The default policy sets free priority to 1 and maximum priority to 100. |
| 174–175 | Բացում է score-ից priority որոշող մեթոդը։ | Opens the method that maps a contribution score to priority. |
| 176–178 | Զրոյական score-ի դեպքում վերադարձնում է անվճար նվազագույն priority-ն։ | Returns the free baseline priority when the score is zero. |
| 179–182 | Ոչ զրոյական score-ը բաժանում է 1024-ի, սահմանափակում max priority-ով, համեմատում free baseline-ի հետ և վերջնականապես պահում սահմանված առավելագույնից ոչ բարձր արժեք։ | For nonzero scores, divides by 1024, caps the result at max priority, applies the free baseline, and ensures the final value never exceeds the maximum. |
| 183–184 | Փակում է policy implementation-ը և բաժանում directory-ից։ | Closes the policy implementation and separates the directory type. |
| 185–190 | Սահմանում է `ResourceDirectory` in-memory տվյալների պահոց՝ node-երի, անունների և resource descriptor-ների համար։ BTreeMap-երը պահում են տվյալները դասավորված key-երով։ | Defines an in-memory `ResourceDirectory` for nodes, names, and resource descriptors. BTreeMaps keep entries ordered by key. |
| 191–192 | Բացում է directory-ի մեթոդները և node ավելացնելու/թարմացնելու գործողությունը։ | Opens directory methods and the node upsert operation. |
| 193–196 | Նախ ստուգում է node advertisement-ը, որպես key օգտագործում է AWE-ID-ի hex արժեքը, map-ում ավելացնում կամ փոխարինում է node-ը և վերադարձնում Ok։ | Validates the node advertisement, uses the AWE-ID hex as the key, inserts/replaces the node in the map, and returns Ok. |
| 197–198 | Սկսում է անուն կապելու գործողությունը։ | Starts the name-binding operation. |
| 199–200 | Նախ վավերացնում է նոր binding-ը, ապա ստուգում՝ արդյոք նույն անունն արդեն գրանցված է։ | Validates the new binding, then checks whether the name already exists. |
| 201–203 | Եթե անունն արդեն պատկանում է այլ AWE-ID-ի, մերժում է ownership takeover-ը։ | Rejects an ownership takeover when the existing name belongs to a different AWE-ID. |
| 204–206 | Նույն սեփականատիրոջ համար պահանջում է revision-ի աճ․ հին կամ հավասար revision-ը մերժվում է։ | Requires the revision to increase for the same owner; stale or equal revisions are rejected. |
| 207–210 | Հաստատված binding-ը տեղադրում է անունների map-ում և վերադարձնում Ok։ | Inserts the accepted binding into the names map and returns Ok. |
| 211–215 | `publish_resource`-ը ստուգում է descriptor-ը, պահում է resource ID-ի տակ և վերադարձնում Ok։ | `publish_resource` validates the descriptor, stores it under its resource ID, and returns Ok. |
| 216–218 | `resolve_name`-ը անունով փնտրում է binding և վերադարձնում optional հղում՝ առանց պատճենելու տվյալը։ | `resolve_name` looks up a binding by name and returns an optional reference without cloning the data. |
| 219–224 | `nodes_for`-ը անցնում է բոլոր node-երով, պահում է միայն պահանջվող capability-ներին համապատասխանողները և վերադարձնում նրանց հղումների vector-ը։ | `nodes_for` iterates all nodes, retains those matching the required capabilities, and returns a vector of references. |
| 225–226 | Փակում է directory implementation-ը և բաժանում թեստային մոդուլից։ | Closes the directory implementation and separates the test module. |
| 227–230 | Միացնում է թեստային մոդուլը և ներմուծում ընթացիկ API-ն ու Identity/Username test helpers-ը։ | Enables the test module and imports the current API plus Identity/Username test helpers. |
| 231–235 | `id()` helper-ը ստեղծում է թեստային identity և վերադարձնում դրա AWE-ID-ը։ | The `id()` helper creates a test identity and returns its AWE-ID. |
| 236–258 | `rename_keeps_resource_id` թեստը նույն owner-ի համար գրանցում է resource-ի հին և նոր անուններ՝ աճող revision-ով, և հաստատում, որ նոր անունը շարունակում է ցույց տալ նույն resource ID-ին։ | `rename_keeps_resource_id` binds old and new names for the same owner with increasing revisions and asserts that the new name still points to the same resource ID. |
| 259–279 | `foreign_owner_cannot_take_name` թեստը նույն անունը գրանցում է մեկ owner-ով, հետո փորձում է այլ owner-ով վերագրանցել և սպասում է սխալի։ | `foreign_owner_cannot_take_name` registers a name under one owner, then attempts to rebind it under another owner and expects an error. |
| 280–300 | `capability_matching_works` թեստը ստեղծում է Storage capability ունեցող node, վավերացնում է advertisement-ը և ստուգում, որ Storage պահանջող query-ն այն ընտրում է։ | `capability_matching_works` creates a node with Storage capability, validates its advertisement, and confirms that a Storage requirement matches it. |
| 301 | Ավարտական տող/ֆայլի newline։ | Final line/file newline. |

## Design and correctness notes / Դիզայնի և ճշտության դիտարկումներ

- `ResourceDirectory` is an in-memory data structure. This file does not persist records, replicate them across peers, or provide a network API.
- `ContributionReceipt::score` is a deterministic weighted score, not proof that a contribution was honestly measured. Receipts need authenticated provenance and anti-replay validation elsewhere.
- `ContributionReceipt` stores period start/end timestamps, but this file does not validate that the period is ordered or bounded.
- `NameBinding.secret` and `ResourceDescriptor.access_commitment` are separate fields; this file does not enforce that they agree. Integrating code must define and validate the relationship.
- `ResourceDescriptor::validate` enforces minimum replicas and basic name checks, but does not prove that three independent replicas actually exist.

- `ResourceDirectory`-ը հիշողության մեջ պահվող կառուցվածք է։ Այս ֆայլը տվյալներ չի պահպանում սկավառակի վրա, չի կրկնօրինակում peer-երի միջև և ցանցային API չի տրամադրում։
- `ContributionReceipt::score`-ը դետերմինիստիկ կշռված միավոր է, ոչ թե ապացույց, որ ներդրումը ազնվորեն է չափվել։ Receipt-ները այլ տեղում պետք է ունենան authenticated provenance և anti-replay ստուգում։
- `ContributionReceipt`-ը պահում է period start/end timestamps, բայց այս ֆայլը չի ստուգում դրանց հերթականությունն ու սահմանները։
- `NameBinding.secret` և `ResourceDescriptor.access_commitment` առանձին դաշտեր են․ այս ֆայլը չի պարտադրում, որ դրանք համապատասխանեն։ Integrating կոդը պետք է սահմանի և վավերացնի այդ կապը։
- `ResourceDescriptor::validate`-ը ստուգում է նվազագույն replica-ներն ու անվան պարզ պայմանները, բայց չի ապացուցում, որ իրականում գոյություն ունեն երեք անկախ replica։

## Tests / Թեստեր

The file contains three unit tests: stable resource ID across rename, rejection of name ownership takeover, and capability matching. They test this in-memory contract only; they do not validate persistence, distributed consensus, replication, or network security.
