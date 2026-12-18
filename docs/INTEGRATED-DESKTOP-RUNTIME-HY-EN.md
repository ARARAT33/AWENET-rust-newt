# AWENET Integrated Desktop Runtime / Միասնական Desktop Runtime

## Purpose / Նպատակ

The desktop application is a WebView shell around one local Rust node. The node owns identity, peer transport, storage, messaging, communities, economy, marketplace and the local HTTP API. The desktop UI is a client of that API; it must not invent local-only success states.

Desktop հավելվածը WebView միջերես է՝ մեկ տեղական Rust հանգույցի շուրջ։ Հանգույցն է կառավարում ինքնությունը, peer կապը, պահոցը, հաղորդագրությունները, համայնքները, տնտեսությունը, Marketplace-ը և տեղական HTTP API-ն։ Desktop UI-ն այդ API-ի հաճախորդն է և չպետք է ձևացնի, թե տեղային գործողությունը հաջողվել է։

## Runtime contract / Գործարկման պայմանագիր

1. Tauri starts the bundled `awe-node` process, unless a local listener is already available at `127.0.0.1:41800`.
2. Startup waits for the local listener before the WebView navigates to `http://127.0.0.1:41800`.
3. The Rust node serves the same desktop UI assets that are bundled from `apps/awe-desktop/ui`. This keeps UI and API on one origin and avoids a separate WebView-origin API connection.
4. The Tauri process owns and stops only the node process it started. A node that was already running is reused and is not terminated by the desktop app.
5. UI modules share `window.AWEUI.apiBase` and `window.AWEUI.request`. GET requests tolerate brief node startup/network delays; non-GET requests are never automatically replayed.

## Identity / Ինքնություն

The default desktop product uses `node.awesecret` in the AWENET data directory. On first start, the Rust product creates this secret if it does not exist, then derives the public AWE ID from it. The optional password-protected `identity.vault` belongs to the explicit `init/run/id` CLI workflow and is not required for the default desktop product.

The `status` command now reports both the optional vault and the default product secret. If the product secret exists and can be authenticated, it prints the public AWE ID. It never prints secret bytes or private key material.

Լռելյայն Desktop արտադրանքը օգտագործում է AWENET տվյալների պանակի `node.awesecret` ֆայլը։ Առաջին գործարկման ժամանակ Rust արտադրանքը ստեղծում է այդ գաղտնիքը, եթե այն չկա, և դրանից ստանում է հանրային AWE ID-ն։ Գաղտնաբառով պաշտպանված կամընտիր `identity.vault`-ը վերաբերում է `init/run/id` CLI ընթացքին և պարտադիր չէ լռելյայն Desktop արտադրանքի համար։

`status` հրամանն այժմ առանձին հայտնում է կամընտիր vault-ի և լռելյայն արտադրանքի գաղտնիքի վիճակը։ Եթե արտադրանքի գաղտնիքը գոյություն ունի և վավեր է, ցուցադրվում է հանրային AWE ID-ն։ Գաղտնի բանալիների պարունակությունը չի ցուցադրվում։

## Connected UI modules / Միացված UI մոդուլներ

- Core dashboard, node identity, network, federation, storage, Messenger, groups and channels, security, settings and diagnostics use the shared local-node API client.
- ONEBANK / ONECOIN, AWENETwork, Marketplace / storefront and Founder screens use the same API origin and shared request client.
- AWEWORK is a navigation and status hub for the AWENET modules already present in this node. It does not claim that external calendars, cloud drives or automation providers are connected.
- AWEStore installs only packages accepted by the node's existing integrity and permission checks.

## Build and verification boundary / Կառուցման և ստուգման սահմանը

These changes are source changes on `rebuild/integrated-runtime-ui`. No tests or runtime verification are claimed here. The branch is intentionally separate from `main`; merge only after the maintainer's own Windows installation and feature checks.
