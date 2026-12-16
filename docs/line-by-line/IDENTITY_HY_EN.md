# AWENET `core/src/identity.rs` — Line-by-line guide / Տող առ տող ուղեցույց

**Source blob:** `881711ed7109887c274c819ce749134f9047657d`  
**Physical lines:** 0  
**Purpose:** AWE-ID, username validation, Ed25519 identity keys, portable identity export, and password-protected local vault.

## Line map / Տողերի բացատրություն

| Lines | Հայերեն բացատրություն | English explanation |
|---|---|---|
| 1 | Ներմուծում է նախագծի սեփական hash helper-ը, որով ստեղծվում է AWE-ID-ը։ | Imports the project's hash helper used to derive AWE-ID values. |
| 2–5 | Ներմուծում է Argon2 և password-hash API-ները՝ salt ստեղծելու, գաղտնաբառից hash ստանալու և հետո այն ստուգելու համար։ | Imports Argon2 and password-hash APIs for salt generation, password hashing, and later verification. |
| 6–9 | Ներմուծում է ChaCha20-Poly1305 AEAD գաղտնագրումն ու nonce-ի տիպը։ AEAD-ը միաժամանակ ապահովում է գաղտնիություն և ciphertext-ի ամբողջականության ստուգում։ | Imports ChaCha20-Poly1305 AEAD encryption and the nonce type. AEAD provides confidentiality and ciphertext integrity/authentication. |
| 10 | Ներմուծում է Ed25519 ստորագրության, ստորագրող բանալու և հանրային բանալիով ստուգման տիպերը։ | Imports Ed25519 signature, signing-key, and public-key verification types. |
| 11 | Ներմուծում է OS-ի պատահական գեներատորը և բայթային բուֆեր լրացնելու trait-ը։ | Imports the OS random generator and byte-buffer filling trait. |
| 12 | Ներմուծում է Serde derive-ները՝ տվյալների կառուցվածքները serialize/deserialize անելու համար։ | Imports Serde derives for serializing and deserializing data structures. |
| 13 | Ներմուծում է SHA-256՝ vault-ի encryption key material-ից 32-բայթանոց բանալի ստանալու համար։ | Imports SHA-256 to derive a 32-byte encryption key from the vault key material. |
| 14 | Ներմուծում է հիշողության մաքրման գործիքները․ `Zeroize`-ը մաքրում է բուֆերը, `Zeroizing`-ը մաքրում է արժեքը drop-ի ժամանակ։ | Imports memory-clearing utilities: `Zeroize` explicitly clears buffers, while `Zeroizing` clears values on drop. |
| 15 | Դատարկ բաժանարար տող։ | Blank separator. |
| 16 | Սահմանում է տեղային vault ֆայլի ձևաչափի տարբերակը՝ 1։ | Sets the local vault file-format version to 1. |
| 17 | Դատարկ տող։ | Blank separator. |
| 18–19 | Սահմանում է `AweId`-ը որպես փակ դաշտով 32-բայթանոց ID։ Փակ tuple դաշտը թույլ չի տալիս արտաքին մոդուլներին կամայականորեն փոխել ներքին բայթերը։ | Defines `AweId` as a 32-byte identifier with a private tuple field, preventing arbitrary external mutation of its bytes. |
| 20–23 | `from_public_key`-ը հանրային բանալուց հաշվում է կայուն AWE-ID՝ օգտագործելով `AWE-ID/v1` domain tag-ը։ Նույն հանրային բանալին նույն ID-ն է տալիս։ | `from_public_key` derives a stable AWE-ID from a public key using the `AWE-ID/v1` domain tag. The same public key yields the same ID. |
| 24–26 | `as_bytes`-ը վերադարձնում է ID-ի ներքին 32 բայթանոց զանգվածի անփոփոխ հղումը։ | `as_bytes` returns an immutable reference to the internal 32-byte identifier. |
| 27–29 | `to_hex`-ը ID-ի բայթերը ներկայացնում է hexadecimal տողով։ | `to_hex` encodes the identifier bytes as a hexadecimal string. |
| 30 | Դատարկ տող։ | Blank separator. |
| 31–40 | `from_hex`-ը հակադարձում է hex ներկայացումը։ 32-րդ տողը վերծանում է, 33–35-ը ստուգում է, որ արդյունքը ճիշտ 32 բայթ է, 36–38-ը պատճենում է ֆիքսված զանգվածի մեջ և վերադարձնում `AweId`։ Սխալ hex կամ երկարություն՝ վերադարձնում է `Err`։ | `from_hex` reverses the hex representation. Line 32 decodes it, lines 33–35 require exactly 32 bytes, lines 36–38 copy into a fixed-size array and return `AweId`. Invalid hex or length returns `Err`. |
| 41 | Դատարկ բաժանարար տող։ | Blank separator. |
| 42–43 | Սահմանում է `Username`-ը որպես String-ի wrapper՝ serialization և equality աջակցությամբ։ | Defines `Username` as a String wrapper with serialization and equality support. |
| 44–46 | Բացում է Username-ի մեթոդները և `new`-ում ցանկացած Into<String> արժեքը վերածում է String-ի։ | Opens the Username implementation and converts any Into<String> input into a String. |
| 47–54 | Վավերացնում է անունը․ դատարկ չպետք է լինի, առավելագույնը 64 բայթ է, և թույլատրվում են միայն ASCII տառեր, թվեր, underscore և hyphen։ Այլ արժեքների դեպքում վերադարձվում է սխալ։ | Validates the username: it must be non-empty, at most 64 bytes, and contain only ASCII letters, digits, underscores, or hyphens. Invalid input returns an error. |
| 55–56 | Վավերացված տողը փաթեթավորում է `Username`-ի մեջ և վերադարձնում։ | Wraps the validated string in `Username` and returns it. |
| 57–60 | `as_str`-ը տրամադրում է օգտանվան անփոփոխ string slice-ը։ | `as_str` exposes an immutable string slice of the username. |
| 61 | Դատարկ տող։ | Blank separator. |
| 62–67 | `IdentityPublic`-ը հրապարակային ինքնության տվյալներն են՝ username, AWE-ID և 32-բայթանոց Ed25519 հանրային բանալի։ Գաղտնի ստորագրող բանալին այստեղ չկա։ | `IdentityPublic` holds public identity data: username, AWE-ID, and the 32-byte Ed25519 public key. The secret signing key is not included. |
| 68 | Դատարկ տող։ | Blank separator. |
| 69–72 | `Identity`-ը պահում է գաղտնի `SigningKey`-ը և հրապարակային տվյալների կառուցվածքը։ `signing_key` դաշտը private է, իսկ `public`-ը հրապարակային է։ | `Identity` stores the secret `SigningKey` and the public identity structure. `signing_key` is private; `public` is exposed. |
| 73–76 | `generate`-ը ստեղծում է նոր պատահական Ed25519 signing key՝ `OsRng`-ով և փոխանցում ներքին կոնստրուկտորին։ | `generate` creates a new random Ed25519 signing key using `OsRng` and delegates to the internal constructor. |
| 77–88 | `from_signing_key`-ը ստանում է հանրային բանալին signing key-ից, հաշվարկում AWE-ID-ը և կազմում `Identity`։ Սա ընդհանուր կետն է նոր և վերականգնված ինքնությունների կառուցման համար։ | `from_signing_key` derives the public key from the signing key, calculates the AWE-ID, and builds `Identity`. It is the shared constructor for newly generated and restored identities. |
| 89–91 | `sign`-ը ստորագրում է հաղորդագրության բայթերը և վերադարձնում 64-բայթանոց Ed25519 ստորագրությունը։ | `sign` signs message bytes and returns a 64-byte Ed25519 signature. |
| 92–97 | `verify`-ը փորձում է կառուցել հանրային բանալի, ստուգում է ստորագրությունը տվյալ հաղորդագրության նկատմամբ և վերադարձնում true միայն հաջողության դեպքում։ Անվավեր հանրային բանալին կամ ստորագրությունը տալիս է false։ | `verify` parses the public key, verifies the signature against the message, and returns true only on success. Invalid public keys or signatures produce false. |
| 98–100 | `export_secret`-ը վերադարձնում է signing key-ի 32 գաղտնի բայթերը։ Սա զգայուն գործողություն է․ վերադարձված պատճենը պետք է չգրանցել log-երում և չպահել անպաշտպան։ | `export_secret` returns the 32 secret bytes of the signing key. This is sensitive: the returned copy must not be logged or stored unprotected. |
| 101–103 | `from_secret`-ը ստանում է username և 32-բայթանոց secret, կառուցում Ed25519 SigningKey և վերականգնում Identity։ | `from_secret` accepts a username and 32-byte secret, constructs an Ed25519 SigningKey, and restores the Identity. |
| 104–105 | Փակում է Identity implementation-ը և թողնում բաժանարար տող։ | Closes the Identity implementation and adds a separator. |
| 106–113 | Սահմանում է `AweSecret` արտահանման կառուցվածքը։ Այն պահում է username, AWE-ID, secret key, public key և signature՝ տողային hex ձևով։ **Կարևոր․ այս կառուցվածքում գաղտնի բանալին plaintext է, ոչ թե գաղտնագրված։** | Defines the `AweSecret` export structure. It stores username, AWE-ID, secret key, public key, and signature as strings/hex. **Important: the secret key in this structure is plaintext, not encrypted.** |
| 114 | Դատարկ տող։ | Blank separator. |
| 115–120 | `AweSecret::generate`-ը վերցնում է Identity-ի username-ը, AWE-ID-ը, գաղտնի բանալին և հանրային բանալին ու դրանք վերածում տողերի։ | `AweSecret::generate` extracts the identity username, AWE-ID, secret key, and public key and encodes them as strings. |
| 121 | Դատարկ տող։ | Blank separator. |
| 122–124 | Կազմում է չորս արժեքներից բաղկացած ստորագրվող հաղորդագրություն, ստորագրում է այն և ստորագրությունը դարձնում hex տող։ Ստորագրությունը ամբողջականության ստուգման համար է, ոչ թե գաղտնագրման։ | Builds a message from the four values, signs it, and hex-encodes the signature. The signature provides integrity/authenticity, not encryption. |
| 125 | Դատարկ տող։ | Blank separator. |
| 126–133 | Հավաքում է վերջնական AweSecret արժեքը՝ բոլոր հինգ դաշտերով։ Քանի որ secret_key-ը ներառված է, ստացված object-ը գաղտնի նյութ է պարունակում։ | Assembles the final AweSecret value with all five fields. Because it includes secret_key, the resulting object contains secret material. |
| 134 | Դատարկ տող։ | Blank separator. |
| 135–137 | `to_bytes`-ը AweSecret-ը serialize է անում pretty JSON byte vector-ի։ Այս մեթոդը ինքնուրույն չի գաղտնագրում JSON-ը։ | `to_bytes` serializes AweSecret into pretty-printed JSON bytes. This method does not encrypt the JSON. |
| 138 | Դատարկ տող։ | Blank separator. |
| 139–144 | `from_bytes`-ը JSON-ից վերականգնում է AweSecret, սխալ JSON-ը փոխակերպում է հասկանալի սխալի, հետո կանչում է ամբողջականության ստուգումը։ | `from_bytes` parses AweSecret from JSON, maps parse errors to a readable error, then verifies integrity. |
| 145 | Դատարկ տող։ | Blank separator. |
| 146–154 | `verify_integrity`-ի առաջին հատվածը վերծանում է հանրային բանալին, ստուգում 32 բայթ երկարությունը և պատճենում ֆիքսված զանգվածի մեջ։ | The first part of `verify_integrity` decodes the public key, requires 32 bytes, and copies it into a fixed-size array. |
| 155–162 | Վերծանում է ստորագրությունը, պահանջում 64 բայթ և պատճենում ֆիքսված զանգվածի մեջ։ | Decodes the signature, requires 64 bytes, and copies it into a fixed-size array. |
| 163–166 | Հանրային բանալուց վերահաշվում է AWE-ID-ը և համեմատում պահված ID-ի հետ։ Տարբերությունը դիտարկվում է որպես tampering։ | Recomputes the AWE-ID from the public key and compares it with the stored ID. A mismatch is treated as tampering. |
| 167 | Դատարկ տող։ | Blank separator. |
| 168–172 | Նույն ձևաչափով վերակազմում է ստորագրված հաղորդագրությունը՝ username, AWE-ID, secret key և public key արժեքներով։ | Reconstructs the signed message using username, AWE-ID, secret key, and public key. |
| 173–177 | Ստուգում է Ed25519 ստորագրությունը։ Անհաջող ստուգումը վերադարձնում է tampering-ի սխալ։ | Verifies the Ed25519 signature. Failure returns a tampering error. |
| 178–180 | Հաջող ստուգումից հետո վերադարձնում է `Ok(())` և փակում մեթոդը։ | Returns `Ok(())` after successful verification and closes the method. |
| 181 | Դատարկ տող։ | Blank separator. |
| 182–200 | `authenticate`-ը նախ ստուգում է ամբողջականությունը, վավերացնում username-ը, վերծանում secret key-ը, պահանջում 32 բայթ, վերականգնում Identity և ստուգում, որ ստացված AWE-ID/public key-ը համընկնում են արտահանված արժեքների հետ։ 195-րդ տողի `unwrap`-ը հանրային բանալու hex decode-ի վրա է․ նախորդ `verify_integrity`-ը արդեն ստուգել է այդ դաշտի վերծանումն ու երկարությունը, սակայն հետագա refactor-ում ավելի լավ է խուսափել unwrap-ից և օգտագործել նախապես վավերացված բայթերը։ | `authenticate` first verifies integrity, validates the username, decodes the secret key, requires 32 bytes, restores the Identity, and checks that the restored AWE-ID/public key match the exported values. Line 195 unwraps public-key hex decoding; prior `verify_integrity` validates that field, but a future refactor should avoid unwrap and reuse the already validated bytes. |
| 201 | Դատարկ տող։ | Blank separator. |
| 202–212 | Սահմանում է `VaultError` enum-ը՝ vault-ի սխալ ձևաչափի, սխալ գաղտնաբառի, encryption failure-ի և password hashing failure-ի տարբերակներով։ `thiserror` derive-ը ստեղծում է Display/Error իրականացումները։ | Defines `VaultError` variants for invalid vault format, invalid password, encryption failure, and password-hashing failure. `thiserror` derives Display/Error implementations. |
| 213 | Դատարկ տող։ | Blank separator. |
| 214–220 | Սահմանում է սերիալացվող ներքին `VaultRecord`՝ version, password hash, 12-բայթանոց nonce և ciphertext դաշտերով։ Secret key-ը պահվում է ciphertext-ի մեջ։ | Defines the serializable internal `VaultRecord`: version, password hash, 12-byte nonce, and ciphertext. The secret key is stored in ciphertext. |
| 221 | Դատարկ տող։ | Blank separator. |
| 222–223 | Սահմանում է `LocalVault` անունով unit struct և բացում մեթոդները։ | Defines the `LocalVault` unit struct and opens its implementation. |
| 224–230 | `seal`-ը սկսում է vault-ի ստեղծումը։ Ստեղծում է պատահական salt, Argon2-ով հաշվում գաղտնաբառը, ստանում PHC hash string-ը և վերլուծում այն։ | `seal` begins vault creation. It generates a random salt, hashes the password with Argon2, obtains the PHC hash string, and parses it. |
| 231–233 | Վերցնում է Argon2 hash output-ը որպես key material, SHA-256-ով բերում 32 բայթի և ստեղծում ChaCha20-Poly1305 cipher։ | Extracts the Argon2 hash output as key material, derives 32 bytes with SHA-256, and constructs the ChaCha20-Poly1305 cipher. |
| 234–239 | Ստեղծում է պատահական 12-բայթանոց nonce, արտահանում signing key-ը և AEAD-ով գաղտնագրում այն։ Encryption-ի սխալը վերածվում է `VaultError::Encryption`-ի։ | Generates a random 12-byte nonce, exports the signing key, and encrypts it with AEAD. Encryption failures map to `VaultError::Encryption`. |
| 240–247 | Ստեղծում է VaultRecord և serialize է անում JSON-ի։ Պահվում են version-ը, password hash-ը, nonce-ը և ciphertext-ը։ Serialize failure-ը վերադարձնում է InvalidFormat։ | Builds a VaultRecord and serializes it as JSON, storing version, password hash, nonce, and ciphertext. Serialization failure maps to InvalidFormat. |
| 248–255 | `open`-ը վերծանում է VaultRecord-ը, ստուգում տարբերակը և parse անում պահպանված password hash-ը։ | `open` deserializes the VaultRecord, checks its version, and parses the stored password hash. |
| 256–258 | Argon2 verifier-ով ստուգում է մուտքագրված գաղտնաբառը։ Սխալ գաղտնաբառը վերադարձնում է InvalidPassword՝ մինչև ciphertext-ը բացելը։ | Uses the Argon2 verifier to check the supplied password. A wrong password returns InvalidPassword before ciphertext decryption. |
| 259–261 | Վերցնում է նույն Argon2 hash output-ը, SHA-256-ով ստանում cipher key և պատրաստում AEAD cipher-ը։ | Extracts the same Argon2 hash output, derives the cipher key with SHA-256, and prepares the AEAD cipher. |
| 262–264 | Վերծանում է ciphertext-ը՝ պահված nonce-ով։ Authentication/decryption failure-ը ներկայացվում է որպես InvalidPassword։ | Decrypts the ciphertext using the stored nonce. Authentication/decryption failure is reported as InvalidPassword. |
| 265–268 | Ստուգում է, որ բացված secret-ը ճիշտ 32 բայթ է։ Սխալ երկարության դեպքում նախ մաքրում է բուֆերը, հետո վերադարձնում InvalidFormat։ | Requires the decrypted secret to be exactly 32 bytes. On wrong length it zeroizes the buffer before returning InvalidFormat. |
| 269–272 | Պատճենում է secret-ը ֆիքսված 32-բայթանոց զանգվածի մեջ, մաքրում է դինամիկ բուֆերը և վերականգնում Identity-ն։ | Copies the secret into a fixed 32-byte array, clears the dynamic buffer, and restores the Identity. |
| 273–274 | Փակում է LocalVault մեթոդներն ու implementation-ը։ | Closes the LocalVault methods and implementation. |
| 275 | Դատարկ տող։ | Blank separator. |
| 276–280 | `secure_random` generic ֆունկցիան վերադարձնում է N երկարությամբ պատահական բայթերի զանգված, որը փաթաթված է `Zeroizing`-ով՝ drop-ի ժամանակ մաքրման համար։ | Generic `secure_random` returns an N-byte random array wrapped in `Zeroizing`, so it is cleared when dropped. |
| 281 | Դատարկ տող։ | Blank separator. |
| 282–284 | Միացնում է test-only մոդուլը և ներմուծում ընթացիկ մոդուլի API-ները։ | Enables the test-only module and imports the current module's API. |
| 285–292 | `identity_sign_verify` թեստը ստեղծում է identity, ստորագրում է `awe` հաղորդագրությունը, հաստատում ճիշտ հաղորդագրության ստորագրությունը և մերժում այլ հաղորդագրության դեպքում։ | `identity_sign_verify` creates an identity, signs `awe`, accepts the signature for the original message, and rejects it for a different message. |
| 293–305 | `vault_roundtrip` թեստը գաղտնագրում է identity secret-ը password-ով, բացում նույն գաղտնաբառով և համեմատում AWE-ID-ն ու secret key-ը։ | `vault_roundtrip` seals the identity secret with a password, opens it with the same password, and compares AWE-ID and secret key. |
| 306–311 | `bad_password_fails` թեստը հաստատում է, որ սխալ գաղտնաբառով vault-ը չի բացվում։ | `bad_password_fails` confirms that a vault cannot be opened with the wrong password. |
| 312–320 | `awesecret_generate_and_auth` թեստը ստեղծում է plaintext AweSecret export, JSON-ով encode/decode է անում և վերականգնում identity-ն։ | `awesecret_generate_and_auth` creates a plaintext AweSecret export, serializes/deserializes JSON, and restores the identity. |
| 321–327 | `random_is_nonconstant` թեստը երկու անկախ 32-բայթանոց պատահական արժեքներ է համեմատում՝ ստուգելով, որ դրանք նույնը չեն։ Սա վիճակագրական/կրիպտոգրաֆիկ որակի ամբողջական ապացույց չէ։ | `random_is_nonconstant` compares two independent 32-byte random values and checks that they differ. This is not a complete statistical or cryptographic randomness proof. |
| 328–329 | Փակում է test module-ը և ավարտում ֆայլը։ | Closes the test module and ends the file. |

## Security findings / Անվտանգության դիտարկումներ

1. **Plaintext export risk:** `AweSecret::generate` + `to_bytes` writes the raw signing secret into JSON. The signature detects tampering but does not encrypt the secret. Store such files only as highly sensitive private-key material, or replace the format with an encrypted export.
2. **Secret copies:** `export_secret` returns an ordinary array copy. Callers should minimize its lifetime and zeroize mutable copies where possible.
3. **Vault design:** the local vault uses Argon2-derived material and ChaCha20-Poly1305 with a random nonce. The exact Argon2 parameters are inherited from `Argon2::default()`; production policy should pin and document the desired cost parameters.
4. **Verification scope:** the unit tests cover sign/verify and vault round trips, but they are not a full cryptographic audit, side-channel assessment, or file-permission test.

1. **Բաց տեքստով արտահանում:** `AweSecret::generate` և `to_bytes` մեթոդները JSON-ում պահում են ստորագրող գաղտնի բանալին։ Ստորագրությունը հայտնաբերում է փոփոխությունը, բայց չի գաղտնագրում բանալին։ Այդ ֆայլերը պահեք միայն որպես խիստ գաղտնի private-key նյութ կամ փոխարինեք ձևաչափը գաղտնագրված արտահանմամբ։
2. **Գաղտնի պատճեններ:** `export_secret`-ը վերադարձնում է սովորական array պատճեն։ Կանչող կոդը պետք է նվազագույնի հասցնի դրա կյանքը և հնարավորության դեպքում մաքրի փոփոխվող պատճենները։
3. **Vault-ի դիզայն:** տեղային vault-ը օգտագործում է Argon2-ից ստացված նյութ և ChaCha20-Poly1305՝ պատահական nonce-ով։ Argon2-ի ճշգրիտ պարամետրերը ժառանգվում են `Argon2::default()`-ից․ արտադրական քաղաքականությունը պետք է ամրագրի և փաստաթղթավորի պահանջվող արժեքները։
4. **Ստուգման սահմանները:** unit թեստերը ստուգում են ստորագրության և vault round-trip դեպքերը, բայց դրանք ամբողջական կրիպտոգրաֆիկ աուդիտ, side-channel գնահատում կամ ֆայլի permissions-ի ստուգում չեն։

## Test coverage / Թեստերի ծածկույթ

The source file includes five tests: signature verification, vault round trip, wrong-password rejection, AweSecret export/authentication round trip, and non-constant random output. Run the complete AWENET workspace test suite before claiming the module is verified.
