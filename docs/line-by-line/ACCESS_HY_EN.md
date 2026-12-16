# AWENET `core/src/access.rs` — Line-by-line guide / Տող առ տող ուղեցույց

**Source blob:** `96bec9cd1e357859f71e0c28b78534256aae2ccf`  
**Source length:** 0 physical lines (including the final newline marker).  
**Language:** Rust  
**Purpose:** Capability-based authorization for open and secret network resources.

Այս ուղեցույցը բացատրում է ֆայլի բոլոր ֆիզիկական տողերը ըստ տողերի միջակայքերի։ Դատարկ տողերը նշված են որպես բաժանարարներ, իսկ շարունակվող արտահայտությունները բացատրվում են ամբողջական կառուցվածքի համատեքստում։

## Line map / Տողերի բացատրություն

| Lines | Հայերեն բացատրություն | English explanation |
|---|---|---|
| 1–5 | Մոդուլի Rust փաստաթղթային մեկնաբանությունն է։ Սահմանում է նպատակը՝ բաց ռեսուրսները հասցեավորվում են AWE-ID/site ID-ով, իսկ գաղտնի ռեսուրսի համար պետք է AccessMap։ Ցանցին փոխանցվում է միայն միակողմանի commitment-ը, ոչ թե գաղտնի capability-ն։ | Module-level Rust documentation. It states that open resources are addressed by AWE-ID/site ID, while secret resources require an AccessMap. Only a one-way commitment is published, not the secret capability. |
| 6 | Դատարկ տող՝ մեկնաբանությունը կոդից առանձնացնելու համար։ | Blank separator between module documentation and imports. |
| 7 | Ներմուծում է OS-ի անվտանգ պատահական գեներատորը՝ `OsRng`, և `RngCore` trait-ը՝ պատահական բայթերը լրացնելու համար։ | Imports the operating-system random generator `OsRng` and `RngCore` for filling random byte arrays. |
| 8 | Ներմուծում է Serde-ի serialize/deserialize derive-ների համար անհրաժեշտ trait-երը։ | Imports Serde traits used by serialization/deserialization derives. |
| 9 | Դատարկ բաժանարար տող։ | Blank separator. |
| 10–14 | Սահմանում է `AccessMode` enum-ը՝ երկու ռեժիմով՝ `Open` և `Secret`։ Derive-ները թույլ են տալիս պատճենել enum-ը, debug տպել, serialize/deserialize անել և համեմատել։ | Defines the `AccessMode` enum with `Open` and `Secret`. Derives enable copying, debugging, serialization, deserialization, and equality comparisons. |
| 15 | Դատարկ տող՝ հաջորդ տվյալների կառուցվածքից առաջ։ | Blank separator before the next data structure. |
| 16–25 | Սահմանում է `AccessMap` կառուցվածքը։ `version`-ը պահում է ձևաչափի տարբերակը, `resource_id`-ը կապում է քարտեզը կոնկրետ ռեսուրսի հետ, `mode`-ը նշում է հասանելիության ռեժիմը, `capability`-ն գաղտնի 32-բայթանոց թույլտվության արժեքն է, իսկ `commitment`-ը հրապարակվող ստուգիչ արժեքն է։ Տող 21-ը հատուկ զգուշացնում է capability-ն դիտարկել գաղտնի բանալու նման։ | Defines `AccessMap`. The version identifies the format, resource_id binds the map to a resource, mode selects access behavior, capability is the secret 32-byte authorization value, and commitment is the public verification value. Line 21 warns that the capability must be treated like a private key. |
| 26 | Դատարկ բաժանարար տող։ | Blank separator. |
| 27–28 | Բացում է `AccessMap`-ի մեթոդների իրականացումը և սահմանում ընթացիկ ձևաչափի տարբերակը՝ 1։ | Opens the `AccessMap` implementation and sets the current format version to 1. |
| 29 | Դատարկ տող։ | Blank separator. |
| 30–32 | `for_node` օգնական կոնստրուկտորը node ID-ն և ռեժիմը փոխանցում է ընդհանուր `generate` մեթոդին։ Առանձին ալգորիթմ չի իրականացնում։ | `for_node` is a convenience constructor that delegates node ID and mode to the shared `generate` method. |
| 33 | Դատարկ տող։ | Blank separator. |
| 34–36 | `for_site` նույն ձևով ստեղծում է քարտեզ կայքի ID-ի համար՝ կրկին օգտագործելով `generate`-ը։ | `for_site` creates a map for a site ID by reusing `generate`. |
| 37 | Դատարկ տող։ | Blank separator. |
| 38–49 | `generate`-ը ստեղծում է նոր քարտեզ։ Տող 39-ը զրոյական 32-բայթանոց բուֆեր է պատրաստում, տող 40-ը լրացնում է այն OS-ի պատահականությամբ, տող 41-ը հաշվարկում է commitment-ը, իսկ 42–48 տողերը հավաքում են վերջնական կառուցվածքը։ Տող 43-ը ֆիքսում է տարբերակը, 44-ը պահում է ռեսուրսի ID-ն, 45-ը՝ ռեժիմը, 46-ը՝ գաղտնի capability-ն, 47-ը՝ commitment-ը։ | `generate` creates a new map. Line 39 allocates a zeroed 32-byte buffer, line 40 fills it with OS randomness, line 41 computes the commitment, and lines 42–48 assemble the result. Lines 43–47 assign version, resource ID, mode, secret capability, and commitment. |
| 50 | Դատարկ տող։ | Blank separator. |
| 51–61 | `commitment` ֆունկցիան ստանում է ռեսուրսի ID-ն ու capability-ն և վերադարձնում 32-բայթանոց BLAKE3 hash։ 54-րդ տողի domain-separation տեքստը տարբերակում է այս hash-ի նպատակը այլ hash-երից։ 55–57 տողերը միացնում են domain tag-ը, resource ID-ն և capability-ն, 52–60 տողերը հաշվում ու վերադարձնում են hash-ի բայթերը։ | `commitment` takes the resource ID and capability and returns a 32-byte BLAKE3 hash. The domain-separation string on line 54 distinguishes this hash purpose from other hashes. Lines 55–57 concatenate the domain tag, resource ID, and capability; lines 52–60 hash and return the bytes. |
| 62 | Դատարկ տող։ | Blank separator. |
| 63–69 | `verify`-ը ստուգում է քարտեզի վավերությունը։ Բոլոր պայմանները պարտադիր են՝ ճիշտ տարբերակ, նույն resource ID, Secret ռեժիմ, capability-ից նորից ստացված hash-ի համընկնում հրապարակված commitment-ի հետ, և կառուցվածքում պահված commitment-ի համընկնում։ `&&`-ը ապահովում է կարճ միացում․ հաջորդ ստուգումները կատարվում են միայն նախորդների հաջողությունից հետո։ | `verify` validates the map. Every condition is required: supported version, matching resource ID, Secret mode, a recomputed hash matching the published commitment, and the map's stored commitment matching the published one. Boolean `&&` short-circuits subsequent checks after a failure. |
| 70 | Դատարկ տող։ | Blank separator. |
| 71–77 | `allows_open_id`-ը պարզ նախնական որոշում է․ Open ռեժիմը թույլատրվում է առանց քարտեզի, Secret ռեժիմը՝ միայն եթե քարտեզի հղումը առկա է։ Սա միայն `Option`-ի առկայությունն է ստուգում, ոչ թե քարտեզի կրիպտոգրաֆիկ վավերությունը․ դրա համար նախատեսված է `verify`/`authorize`։ | `allows_open_id` is a preliminary presence check: Open is allowed without a map, Secret only when a map reference is present. It does not cryptographically validate the map; that is handled by `verify`/`authorize`. |
| 78 | Դատարկ տող՝ երկրորդ կառուցվածքից առաջ։ | Blank separator before the second structure. |
| 79–83 | Սահմանում է `AccessDescriptor` հրապարակվող նկարագրիչը։ Այն պարունակում է ռեժիմը և կամընտիր commitment-ը, բայց չի պարունակում գաղտնի capability-ն։ | Defines the publishable `AccessDescriptor`. It stores the access mode and an optional commitment, but not the secret capability. |
| 84 | Դատարկ տող։ | Blank separator. |
| 85–91 | Բացում է `AccessDescriptor` մեթոդները և սահմանում `open` կոնստրուկտորը։ Այն ստեղծում է Open ռեժիմ՝ առանց commitment-ի։ | Opens the descriptor implementation and defines the `open` constructor, which creates Open mode with no commitment. |
| 92 | Դատարկ տող։ | Blank separator. |
| 93–99 | `secret` կոնստրուկտորը վերցնում է `AccessMap` և հրապարակվող descriptor-ի մեջ պատճենում միայն դրա commitment-ը։ Գաղտնի capability-ն դուրս չի գալիս descriptor։ | The `secret` constructor accepts an `AccessMap` and copies only its commitment into the public descriptor. The secret capability is not exposed through the descriptor. |
| 100–111 | `authorize`-ը վերջնական թույլտվության ստուգումն է։ Open ռեժիմը անմիջապես վերադարձնում է true։ Secret ռեժիմում `commitment.as_ref()`-ը վերցնում է commitment-ի հղումը, `zip(map)`-ը պահանջում է, որ միաժամանակ գոյություն ունենան commitment և քարտեզ, `map`-ը կանչում է քարտեզի կրիպտոգրաֆիկ `verify`-ը, իսկ `unwrap_or(false)`-ը բացակայող տվյալների դեպքում մերժում է մուտքը։ | `authorize` performs the final access decision. Open mode returns true. For Secret mode, `as_ref()` borrows the commitment, `zip(map)` requires both commitment and map, `map` invokes cryptographic verification, and `unwrap_or(false)` denies access when either value is absent. |
| 112 | Դատարկ տող՝ թեստային մոդուլից առաջ։ | Blank separator before tests. |
| 113–115 | `cfg(test)`-ը ներառում է հաջորդ մոդուլը միայն թեստերի գործարկման ժամանակ։ `use super::*`-ը ներմուծում է վերևում սահմանված API-ները։ | `cfg(test)` compiles the following module only for tests. `use super::*` imports the module's public items into the test scope. |
| 116 | Դատարկ տող։ | Blank separator. |
| 117–122 | `open_is_available_by_id` թեստը ստեղծում է test resource ID, բաց descriptor և հաստատում, որ Open ռեսուրսը թույլատրվում է առանց քարտեզի։ | `open_is_available_by_id` creates a test resource ID and an Open descriptor, then asserts that an Open resource is authorized without a map. |
| 123 | Դատարկ տող՝ հաջորդ թեստից առաջ։ | Blank separator before the next test. |
| 124–134 | `secret_requires_the_access_map` թեստը ստուգում է երեք դեպք՝ քարտեզի բացակայության դեպքում մերժում, ճիշտ քարտեզի դեպքում թույլտվություն, և նույն ռեսուրսի համար այլ պատահական քարտեզի դեպքում մերժում։ Սա հաստատում է, որ միայն քարտեզի առկայությունը բավարար չէ վերջնական `authorize` ստուգման համար։ | `secret_requires_the_access_map` tests three cases: deny without a map, allow with the correct map, and deny with a different randomly generated map for the same resource. This confirms that mere map presence is insufficient for the final `authorize` check. |

## Security observations / Անվտանգության դիտարկումներ

- The capability is secret material. Never log it, publish it, or include it in public descriptors.
- The commitment is a verifier, not an encryption mechanism. Resource content still needs its own confidentiality protection.
- `allows_open_id` is only a presence check. Use `AccessDescriptor::authorize` for the actual Secret-mode check.
- A caller must still enforce authorization at every resource-serving boundary; defining this helper does not automatically protect network handlers.

- Capability-ն գաղտնի տվյալ է․ այն երբեք մի գրանցեք log-երում, մի հրապարակեք և մի ներառեք հանրային descriptor-ներում։
- Commitment-ը ստուգիչ է, ոչ թե գաղտնագրման մեխանիզմ։ Ռեսուրսի բովանդակության գաղտնիությունը պետք է պաշտպանվի առանձին։
- `allows_open_id`-ը միայն քարտեզի առկայությունն է ստուգում։ Secret ռեժիմի իրական ստուգման համար օգտագործեք `AccessDescriptor::authorize`։
- Յուրաքանչյուր ռեսուրս տրամադրող ցանցային կետ պետք է ինքնուրույն կիրառի authorization-ը․ այս helper-ի գոյությունը ինքնաբերաբար չի պաշտպանում բոլոր handler-ները։

## Tests / Թեստեր

Existing unit tests in this file cover Open access, missing Secret map, valid Secret map, and wrong Secret map. Run the repository's Rust test suite before treating this module as verified.
