//! Bilingual message catalog for the AWENET product UI.
//!
//! English and Armenian (hy) strings with deterministic key ordering and
//! English fallback for missing translations. The catalog is the single
//! source of truth for the desktop economy screens (AWENETwork, ONECOIN
//! wallet, ONECOIN Market, Founder Control Center); the node serves it to
//! the UI through `GET /api/i18n/messages`.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const FALLBACK_LOCALE: &str = "en";

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Locale {
    En,
    Hy,
}

impl Locale {
    pub fn code(&self) -> &'static str {
        match self {
            Locale::En => "en",
            Locale::Hy => "hy",
        }
    }

    /// Parses a locale code (`en`, `hy`); anything else is rejected.
    pub fn from_code(code: &str) -> Option<Self> {
        match code.trim() {
            "en" => Some(Locale::En),
            "hy" => Some(Locale::Hy),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageEntry {
    pub en: String,
    pub hy: String,
}

impl MessageEntry {
    fn new(en: &str, hy: &str) -> Self {
        MessageEntry {
            en: en.to_string(),
            hy: hy.to_string(),
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Catalog {
    entries: BTreeMap<String, MessageEntry>,
}

impl Catalog {
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds or replaces a key with its English and Armenian texts.
    pub fn add(&mut self, key: &str, en: &str, hy: &str) {
        let entry = MessageEntry::new(en, hy);
        self.entries.insert(key.to_string(), entry);
    }

    pub fn key_count(&self) -> usize {
        self.entries.len()
    }

    /// Returns the translation, falling back to English when the Armenian
    /// text is empty and to the key itself when the key is unknown.
    pub fn get<'a>(&'a self, locale: Locale, key: &'a str) -> &'a str {
        match self.entries.get(key) {
            Some(entry) => match locale {
                Locale::En => entry.en.as_str(),
                Locale::Hy if entry.hy.is_empty() => entry.en.as_str(),
                Locale::Hy => entry.hy.as_str(),
            },
            None => key,
        }
    }

    /// Returns the flat key-to-text map for `locale`, applying the same
    /// fallback rules as [`Catalog::get`]. Unknown keys are omitted, so a
    /// caller can distinguish "known message" from "raw identifier".
    pub fn messages(&self, locale: Locale) -> BTreeMap<String, String> {
        self.entries
            .iter()
            .map(|(key, entry)| {
                let text = match locale {
                    Locale::En => entry.en.as_str(),
                    Locale::Hy if entry.hy.is_empty() => entry.en.as_str(),
                    Locale::Hy => entry.hy.as_str(),
                };
                (key.clone(), text.to_string())
            })
            .collect()
    }

    /// Renders a message, replacing named placeholders such as {score}.
    pub fn format(&self, locale: Locale, key: &str, args: &BTreeMap<&str, String>) -> String {
        let mut out = self.get(locale, key).to_string();
        for (name, value) in args {
            let placeholder = format!("{{{name}}}");
            if out.contains(&placeholder) {
                out = out.replace(&placeholder, value);
            }
        }
        out
    }
}

/// The built-in product catalog used by the desktop UI.
pub fn product_catalog() -> Catalog {
    let mut c = Catalog::new();
    c.add("welcome", "Welcome to AWENET", "Բարի գալուստ AWENET");
    c.add("nav_home", "Home", "Գլխավոր");
    c.add("nav_browser", "Browser", "Զննիչ");
    c.add("nav_messenger", "Messenger", "Նամականի");
    c.add("nav_storage", "Storage", "Պահեստ");
    c.add("nav_store", "Store", "Խանութ");
    c.add("nav_economy", "Economy", "Տնտեսություն");
    c.add("nav_settings", "Settings", "Կարգավորումներ");
    c.add("status_online", "Online", "Առցանց");
    c.add("status_offline", "Offline", "Անցանց");
    c.add("health_title", "Product health", "Ապրանքի առողջություն");
    c.add(
        "health_score",
        "Health score: {score}",
        "Առողջության միավոր՝ {score}",
    );
    c.add("peers_known", "Known peers", "Հայտնի հասակակիցներ");
    c.add("alerts_title", "Alerts", "Տագնապներ");
    c.add("notifications_title", "Notifications", "Ծանուցումներ");
    c.add(
        "backup_title",
        "Backup and restore",
        "Պահուստավորում և վերականգնում",
    );
    c.add("updates_title", "Software update", "Ծրագրային թարմացում");
    c.add("quota_title", "Quota usage", "Քվոտայի օգտագործում");
    c.add("theme_light", "Light theme", "Բաց տեսք");
    c.add("theme_dark", "Dark theme", "Մուգ տեսք");
    c.add("command_palette", "Command palette", "Հրամանների վահանակ");
    c.add("lang_toggle", "Language", "Լեզու");

    // --- Economy screen statuses, categories and levels -------------------
    c.add("status_published", "Published", "Հրապարակված");
    c.add("status_closed", "Closed", "Փակված");
    c.add("status_cancelled", "Cancelled", "Չեղարկված");
    c.add("status_submitted", "Submitted", "Ներկայացված");
    c.add("status_approved", "Approved", "Հաստատված");
    c.add("status_rejected", "Rejected", "Մերժված");
    c.add("status_revising", "Revising", "Վերանայման ենթակա");
    c.add("status_held", "Held in escrow", "Պահված էսքրոում");
    c.add("status_released", "Released", "Փոխանցված");
    c.add("status_refunded", "Refunded", "Վերադարձված");
    c.add("status_disputed", "Disputed", "Վիճարկված");
    c.add("status_settled", "Settled", "Կարգավորված");
    c.add("status_expired", "Expired", "Ժամկետանց");
    c.add("cat_engineering", "Engineering", "Ծրագրավորում");
    c.add("cat_design", "Design", "Դիզայն");
    c.add("cat_content", "Content", "Բովանդակություն");
    c.add("cat_network", "Network", "Ցանց");
    c.add("cat_community", "Community", "Համայնք");
    c.add("cx_beginner", "Beginner", "Սկսնակ");
    c.add("cx_intermediate", "Intermediate", "Միջին");
    c.add("cx_advanced", "Advanced", "Բարձր");
    c.add("cx_expert", "Expert", "Փորձագետ");
    c.add("kind_digital", "Digital", "Թվային");
    c.add("kind_service", "Service", "Ծառայություն");
    c.add("kind_physical", "Physical", "Ֆիզիկական");
    c.add("level_beginner", "Beginner", "Սկսնակ");
    c.add("level_contributor", "Contributor", "Մասնակից");
    c.add(
        "level_advanced",
        "Advanced Contributor",
        "Փորձառյալ մասնակից",
    );
    c.add("level_expert", "Expert", "Փորձագետ");
    c.add("level_master", "Master Contributor", "Ավագ մասնակից");

    // --- AWENETwork participant board -------------------------------------
    c.add(
        "awk_hero_title",
        "Official work platform",
        "Պաշտոնական աշխատանքային հարթակ",
    );
    c.add(
        "awk_hero_sub",
        "Founder-published tasks for the AWENET network. Accept a task, deliver real work, and the founder reviews every submission before ONECOIN is minted.",
        "Հիմնադրի հրապարակած առաջադրանքները AWENET ցանցի համար: Ընդունիր առաջադրանքը, կատարիր իրական աշխատանք, և հիմնադիրը ստուգում է ամեն ներկայացումը՝ մինչև ONECOIN-ի թողարկումը:",
    );
    c.add("awk_tab_tasks", "Tasks", "Առաջադրանքներ");
    c.add("awk_tab_mywork", "My Work", "Իմ աշխատանքները");
    c.add("awk_tab_suggest", "Suggest a task", "Առաջարկել առաջադրանք");
    c.add("awk_page_title", "AWENETwork", "AWENETwork");
    c.add("awk_board_title", "Task board", "Առաջադրանքների վահանակ");
    c.add(
        "awk_filter_all_categories",
        "All categories",
        "Բոլոր կատեգորիաները",
    );
    c.add("awk_filter_all_levels", "All levels", "Բոլոր մակարդակները");
    c.add("awk_filter_any_status", "Any status", "Ցանկացած կարգավիճակ");
    c.add(
        "awk_filter_min_reward",
        "Min reward (ONECOIN)",
        "Նվազագույն պարգև (ONECOIN)",
    );
    c.add("awk_apply", "Apply filters", "Կիրառել զտիչները");
    c.add(
        "awk_loading_tasks",
        "Loading tasks…",
        "Առաջադրանքները բեռնվում են…",
    );
    c.add(
        "awk_mywork_title",
        "My work profile",
        "Իմ աշխատանքային պրոֆիլը",
    );
    c.add(
        "awk_loading_profile",
        "Loading profile…",
        "Պրոֆիլը բեռնվում է…",
    );
    c.add(
        "awk_suggest_notice",
        "Suggestions are community proposals. They never become official tasks until the founder reviews and publishes them. No reward is promised before publication.",
        "Առաջարկները համայնքի նախաձեռնություններ են: Դրանք երբեք պաշտոնական առաջադրանք չեն դառնում, քանի դեռ հիմնադիրը դրանք չի ստուգել ու հրապարակել: Հրապարակումից առաջ ոչ մի պարգև չի խոստացվում:",
    );
    c.add("awk_title_ph", "Title (required)", "Վերնագիր (պարտադիր)");
    c.add(
        "awk_suggest_reward_ph",
        "Suggested reward (ONECOIN)",
        "Առաջարկվող պարգև (ONECOIN)",
    );
    c.add(
        "awk_deadline_ph",
        "Deadline (unix seconds, optional)",
        "Վերջնաժամկետ (unix վայրկյան, ըստ ցանկության)",
    );
    c.add(
        "awk_desc_ph",
        "Detailed description (required)",
        "Մանրամասն նկարագրություն (պարտադիր)",
    );
    c.add(
        "awk_outcome_ph",
        "Expected outcome (required)",
        "Սպասվող արդյունք (պարտադիր)",
    );
    c.add(
        "awk_criteria_ph",
        "Acceptance criteria, one per line (at least one required)",
        "Ընդունման չափանիշներ՝ մեկական տող վրա (առնվազն մեկը պարտադիր)",
    );
    c.add(
        "awk_suggest_submit",
        "Submit suggestion",
        "Ուղարկել առաջարկը",
    );
    c.add(
        "awk_suggest_state",
        "Awaiting founder approval — nothing is official until published.",
        "Սպասում է հիմնադրի հաստատմանը՝ ոչինչ պաշտոնական չէ, մինչև հրապարակվի:",
    );
    c.add(
        "awk_empty_board",
        "No tasks match these filters yet. The founder publishes official tasks here.",
        "Այս զտիչներին դեռ ոչ մի առաջադրանք չի համապատասխանում: Հիմնադիրը պաշտոնական առաջադրանքները հրապարակում է այստեղ:",
    );
    c.add(
        "awk_board_unavailable",
        "Task board unavailable: {message}",
        "Առաջադրանքների վահանակն անհասանելի է՝ {message}",
    );
    c.add(
        "awk_contributors",
        "{count} contributor(s)",
        "{count} մասնակից",
    );
    c.add(
        "awk_deadline_short",
        "deadline {date}",
        "վերջնաժամկետ {date}",
    );
    c.add("awk_open_task", "Open task", "Բացել առաջադրանքը");
    c.add("awk_phase", "Phase {n}: {name}", "Փուլ {n}՝ {name}");
    c.add(
        "awk_task_eyebrow",
        "AWENETwork / Task #{id}",
        "AWENETwork / Առաջադրանք #{id}",
    );
    c.add("awk_details", "Details", "Մանրամասներ");
    c.add("awk_category", "Category", "Կատեգորիա");
    c.add("awk_complexity", "Complexity", "Բարդություն");
    c.add("awk_status", "Status", "Կարգավիճակ");
    c.add("awk_reward", "Reward", "Պարգև");
    c.add("awk_deadline_label", "Deadline", "Վերջնաժամկետ");
    c.add("awk_team", "Team work", "Թիմային աշխատանք");
    c.add("awk_team_allowed", "allowed", "թույլատրվում է");
    c.add("awk_team_solo", "solo", "անհատական");
    c.add("awk_contributors_label", "Contributors", "Մասնակիցներ");
    c.add("awk_outcome", "Expected outcome", "Սպասվող արդյունք");
    c.add(
        "awk_criteria",
        "Acceptance criteria",
        "Ընդունման չափանիշներ",
    );
    c.add("awk_phases", "Phases", "Փուլեր");
    c.add("awk_participate", "Participate", "Մասնակցել");
    c.add(
        "awk_participate_notice",
        "Accept the task first, then submit evidence of your work. The founder personally reviews every submission; the reward is paid only after approval.",
        "Նախ ընդունիր առաջադրանքը, ապա ներկայացրու աշխատանքիդ ապացույցները: Հիմնադիրն անձամբ է ստուգում ամեն ներկայացումը, պարգևը վճարվում է միայն հաստատումից հետո:",
    );
    c.add("awk_accept", "Accept this task", "Ընդունել այս առաջադրանքը");
    c.add(
        "awk_accept_ok",
        "Task accepted. You can now work and submit.",
        "Առաջադրանքն ընդունված է: Այժմ կարող ես աշխատել և ներկայացնել:",
    );
    c.add(
        "awk_accept_fail",
        "Accept failed: {message}",
        "Ընդունումը ձախողվեց՝ {message}",
    );
    c.add("awk_submit_work", "Submit work", "Ներկայացնել աշխատանքը");
    c.add(
        "awk_evidence_ph",
        "Evidence: one link, file reference or proof per line (at least 1, max 16, 512 chars each)",
        "Ապացույցներ՝ մեկ հղում, ֆայլի հղում կամ ապացույց մեկ տողում (առնվազն 1, առավելագույնը 16, յուրաքանչյուրը 512 նշան)",
    );
    c.add(
        "awk_note_ph",
        "Note for the reviewer (optional)",
        "Գրառում ստուգողի համար (ըստ ցանկության)",
    );
    c.add("awk_submit", "Submit for review", "Ուղարկել ստուգման");
    c.add(
        "awk_evidence_required",
        "Add at least one line of evidence.",
        "Ավելացրու առնվազն մեկ տող ապացույց:",
    );
    c.add(
        "awk_submit_ok",
        "Submitted (#{id}). Status: awaiting founder review. No reward is paid before approval.",
        "Ներկայացված է (#{id}): Կարգավիճակը՝ սպասում է հիմնադրի ստուգմանը: Հաստատումից առաջ պարգև չի վճարվում:",
    );
    c.add(
        "awk_submit_fail",
        "Submit failed: {message}",
        "Ներկայացումը ձախողվեց՝ {message}",
    );
    c.add("awk_back", "← Back to the task board", "← Վերադարձ վահանակ");
    c.add(
        "awk_task_unavailable",
        "Task unavailable: {message}",
        "Առաջադրանքն անհասանելի է՝ {message}",
    );
    c.add("awk_aweid", "AWE ID", "AWE ID");
    c.add("awk_level", "Level", "Մակարդակ");
    c.add(
        "awk_accepted_tasks",
        "Accepted tasks",
        "Ընդունված առաջադրանքներ",
    );
    c.add("awk_approved", "Approved", "Հաստատված");
    c.add("awk_rejected", "Rejected", "Մերժված");
    c.add("awk_revising", "Revising", "Վերանայման ենթակա");
    c.add("awk_earned", "Earned", "Վաստակված");
    c.add("awk_my_submissions", "My submissions", "Իմ ներկայացումները");
    c.add(
        "awk_empty_submissions",
        "No submissions yet. Accept a task from the board and submit your work.",
        "Դեռ ներկայացումներ չկան: Ընդունիր առաջադրանք վահանակից և ներկայացրու աշխատանքդ:",
    );
    c.add("awk_task_ref", "task #{id}", "առաջադրանք #{id}");
    c.add("awk_paid", "paid {amount}", "վճարված {amount}");
    c.add(
        "awk_founder_review",
        "Founder review:",
        "Հիմնադրի ստուգում՝",
    );
    c.add(
        "awk_resub_ph",
        "New evidence, one per line",
        "Նոր ապացույցներ՝ մեկական տող վրա",
    );
    c.add("awk_resubmit", "Resubmit", "Կրկին ներկայացնել");
    c.add(
        "awk_resubmit_fail",
        "Resubmit failed: {message}",
        "Կրկին ներկայացումը ձախողվեց՝ {message}",
    );
    c.add(
        "awk_profile_unavailable",
        "Profile unavailable: {message}",
        "Պրոֆիլն անհասանելի է՝ {message}",
    );
    c.add(
        "awk_suggest_ok",
        "Suggestion #{id} recorded. It becomes an official task only if the founder approves and publishes it.",
        "Առաջարկ #{id} գրանցված է: Այն պաշտոնական առաջադրանք է դառնում միայն այն դեպքում, եթե հիմնադիրը հաստատի և հրապարակի:",
    );
    c.add(
        "awk_suggest_fail",
        "Suggestion rejected: {message}",
        "Առաջարկը մերժվեց՝ {message}",
    );

    // --- ONECOIN Market (AWENET Store) ------------------------------------
    c.add("mkt_hero_title", "AWENET Store", "AWENET խանութ");
    c.add(
        "mkt_hero_sub",
        "Products and services priced in ONECOIN. Buyer payments are held in escrow and released to the seller only after delivery confirmation; sale revenue is a transfer, never new issuance.",
        "ONECOIN-ով գնակշռված ապրանքներ և ծառայություններ: Գնորդի վճարումները պահվում են էսքրոում և վաճառողին են փոխանցվում միայն առաքման հաստատումից հետո, վաճառքի եկամուտը փոխանցում է, ոչ թե նոր թողարկում:",
    );
    c.add("mkt_page_title", "ONECOIN Market", "ONECOIN շուկա");
    c.add("mkt_tab_browse", "Browse", "Դիտել");
    c.add("mkt_tab_sell", "Sell", "Վաճառել");
    c.add("mkt_tab_orders", "My orders", "Իմ պատվերները");
    c.add("mkt_catalog", "Catalog", "Կատալոգ");
    c.add("mkt_search_ph", "Search products", "Որոնել ապրանքներ");
    c.add("mkt_all_kinds", "All kinds", "Բոլոր տեսակները");
    c.add("mkt_category_ph", "Category", "Կատեգորիա");
    c.add("mkt_search", "Search", "Որոնել");
    c.add(
        "mkt_loading_catalog",
        "Loading catalog…",
        "Կատալոգը բեռնվում է…",
    );
    c.add("mkt_seller_title", "My seller page", "Իմ վաճառողի էջը");
    c.add(
        "mkt_title_ph",
        "Product title (required)",
        "Ապրանքի անվանում (պարտադիր)",
    );
    c.add(
        "mkt_category_opt",
        "Category (optional)",
        "Կատեգորիա (ըստ ցանկության)",
    );
    c.add(
        "mkt_price_ph",
        "Price (ONECOIN, decimal)",
        "Գին (ONECOIN, տասնորդական)",
    );
    c.add(
        "mkt_stock_ph",
        "Stock (empty = unlimited)",
        "Պահեստ (դատարկ = անսահմանափակ)",
    );
    c.add(
        "mkt_desc_ph",
        "Description (optional)",
        "Նկարագրություն (ըստ ցանկության)",
    );
    c.add("mkt_list", "List product", "Ավելացնել ապրանքը");
    c.add(
        "mkt_orders_notice",
        "As a buyer you confirm delivery to release the escrow, or open a dispute for the founder to settle. Digital goods and services are delivered directly between people; the escrow only guards the payment.",
        "Որպես գնորդ՝ դու հաստատում ես առաքումը՝ էսքրոուն ազատելու համար, կամ վեճ ես բացում՝ հիմնադրի կարգավորման համար: Թվային ապրանքներն ու ծառայությունները մարդիկ իրար միջև են փոխանցում, էսքրոուն պահպանում է միայն վճարումը:",
    );
    c.add(
        "mkt_loading_orders",
        "Loading orders…",
        "Պատվերները բեռնվում են…",
    );
    c.add(
        "mkt_empty_products",
        "No products match. The catalog fills as sellers list products.",
        "Ոչ մի ապրանք չի համապատասխանում: Կատալոգը լրանում է, երբ վաճառողները ապրանքներ են ավելացնում:",
    );
    c.add(
        "mkt_catalog_unavailable",
        "Catalog unavailable: {message}",
        "Կատալոգն անհասանելի է՝ {message}",
    );
    c.add("mkt_general", "general", "ընդհանուր");
    c.add("mkt_unlimited", "unlimited stock", "անսահմանափակ պահեստ");
    c.add("mkt_unlimited_short", "unlimited", "անսահմանափակ");
    c.add("mkt_left", "{count} left", "մնացել է {count}");
    c.add("mkt_sold_out", "sold out", "սպառված է");
    c.add("mkt_sold", "{count} sold", "վաճառված {count}");
    c.add("mkt_buy", "Buy with ONECOIN", "Գնել ONECOIN-ով");
    c.add(
        "mkt_order_ok",
        "Order #{id} funded ({amount}). Held in escrow until you confirm delivery.",
        "Պատվեր #{id} ֆինանսավորված է ({amount}): Պահվում է էսքրոում մինչև առաքման հաստատումը:",
    );
    c.add(
        "mkt_buy_fail",
        "Purchase failed: {message}",
        "Գնումը ձախողվեց՝ {message}",
    );
    c.add(
        "mkt_price_required",
        "A price in ONECOIN is required.",
        "ONECOIN-ով գինը պարտադիր է:",
    );
    c.add(
        "mkt_listed",
        "Listed as product #{id}. It is now visible in the catalog.",
        "Ավելացված է որպես ապրանք #{id}: Այժմ երևում է կատալոգում:",
    );
    c.add(
        "mkt_list_fail",
        "Listing failed: {message}",
        "Ավելացումը ձախողվեց՝ {message}",
    );
    c.add("mkt_stat_products", "Products", "Ապրանքներ");
    c.add("mkt_stat_active", "Active: {count}", "Ակտիվ՝ {count}");
    c.add("mkt_stat_sold", "Sold units", "Վաճառված միավորներ");
    c.add(
        "mkt_stat_escrow",
        "Escrow releases on confirmation",
        "Էսքրոուն ազատվում է հաստատումից հետո",
    );
    c.add("mkt_active", "active", "ակտիվ");
    c.add("mkt_inactive", "inactive", "ոչ ակտիվ");
    c.add(
        "mkt_new_price_ph",
        "New price (ONECOIN)",
        "Նոր գին (ONECOIN)",
    );
    c.add(
        "mkt_new_stock_ph",
        "New stock (empty = unlimited)",
        "Նոր պահեստ (դատարկ = անսահմանափակ)",
    );
    c.add("mkt_save", "Save changes", "Պահպանել փոփոխությունները");
    c.add("mkt_deactivate", "Deactivate", "Ոչ ակտիվացնել");
    c.add(
        "mkt_empty_listings",
        "You have no listings yet. Products you list appear in the catalog immediately.",
        "Դեռ ապրանքներ չունես: Ավելացրած ապրանքներդ անմիջապես հայտնվում են կատալոգում:",
    );
    c.add(
        "mkt_update_fail",
        "Update failed: {message}",
        "Թարմացումը ձախողվեց՝ {message}",
    );
    c.add(
        "mkt_deactivate_fail",
        "Deactivation failed: {message}",
        "Ոչ ակտիվացումը ձախողվեց՝ {message}",
    );
    c.add(
        "mkt_seller_unavailable",
        "Seller page unavailable: {message}",
        "Վաճառողի էջն անհասանելի է՝ {message}",
    );
    c.add("mkt_role", "you are the {role}", "դու {role} ես");
    c.add("mkt_role_buyer", "buyer", "գնորդ");
    c.add("mkt_role_seller", "seller", "վաճառող");
    c.add("mkt_fee", "fee {amount}", "միջնորդավճար {amount}");
    c.add("mkt_buyer", "buyer", "գնորդ");
    c.add("mkt_seller", "seller", "վաճառող");
    c.add("mkt_dispute", "Dispute:", "Վեճ՝");
    c.add(
        "mkt_awaiting_ruling",
        "awaiting founder ruling",
        "սպասում է հիմնադրի որոշմանը",
    );
    c.add(
        "mkt_confirm",
        "Confirm delivery (release escrow)",
        "Հաստատել առաքումը (ազատել էսքրոուն)",
    );
    c.add("mkt_open_dispute", "Open dispute", "Բացել վեճ");
    c.add(
        "mkt_confirm_ok",
        "Escrow released. Seller received {amount}.",
        "Էսքրոուն ազատված է: Վաճառողը ստացավ {amount}:",
    );
    c.add(
        "mkt_confirm_fail",
        "Confirm failed: {message}",
        "Հաստատումը ձախողվեց՝ {message}",
    );
    c.add(
        "mkt_dispute_prompt",
        "Describe the problem with this order:",
        "Նկարագրիր այս պատվերի խնդիրը՝",
    );
    c.add(
        "mkt_dispute_ok",
        "Dispute opened. The founder will settle it.",
        "Վեճը բացված է: Հիմնադիրը կկարգավորի այն:",
    );
    c.add(
        "mkt_dispute_fail",
        "Dispute failed: {message}",
        "Վեճի բացումը ձախողվեց՝ {message}",
    );
    c.add(
        "mkt_empty_orders",
        "No orders yet. Purchases appear here with their escrow status.",
        "Դեռ պատվերներ չկան: Գնումները հայտնվում են այստեղ իրենց էսքրոուի կարգավիճակով:",
    );
    c.add(
        "mkt_orders_unavailable",
        "Orders unavailable: {message}",
        "Պատվերներն անհասանելի են՝ {message}",
    );
    c.add("mkt_tab_network", "Network", "Ցանց");
    c.add("mkt_network_title", "Network catalog", "Ցանցային կատալոգ");
    c.add(
        "mkt_network_notice",
        "Listings other nodes announced over the marketplace sync stream, priced in testnet ONECOIN. Discovery only: a listing points at the seller's node, it is not an order route, and cross-node order execution is not implemented yet — purchases settle on the seller's own ledger.",
        "Այլ հանգույցների հայտարարած ապրանքները marketplace sync հոսքով՝ թեստնետ ONECOIN գներով։ Միայն հայտնաբերում է. հայտարարությունը ցույց է տալիս վաճառողի հանգույցը, պատվերի ուղի չէ, և հանգույցների միջև պատվերի կատարումը դեռ չի իրականացվել՝ գնումները հաշվարկվում են վաճառողի սեփական գրանցամատյանում։",
    );
    c.add(
        "mkt_loading_network",
        "Loading network catalog…",
        "Ցանցային կատալոգը բեռնվում է…",
    );
    c.add(
        "mkt_network_count",
        "{count} listing(s) announced by other nodes",
        "Այլ հանգույցների հայտարարած {count} ապրանք",
    );
    c.add(
        "mkt_empty_network",
        "No network listings yet. Listings appear here when connected seller nodes announce their products; an empty catalog means nothing was announced, not that the market is closed.",
        "Դեռ ցանցային հայտարարություններ չկան։ Դրանք հայտնվում են այստեղ, երբ միացած վաճառող հանգույցները հայտարարում են իրենց ապրանքները. դատարկ կատալոգը նշանակում է, որ ոչինչ չի հայտարարվել, ոչ թե շուկան փակ է։",
    );
    c.add(
        "mkt_network_unavailable",
        "Network catalog unavailable (node not connected?): {message}",
        "Ցանցային կատալոգն անհասանելի է (հանգույցը միացած չէ՞)՝ {message}",
    );
    c.add(
        "mkt_seller_node",
        "seller node {address}",
        "վաճառողի հանգույց՝ {address}",
    );
    c.add(
        "mkt_last_seen",
        "last seen {when}",
        "վերջին անգամ տեսնվել է՝ {when}",
    );

    // --- Messenger prekey bundle ------------------------------------------
    c.add(
        "pk_bundle_title",
        "My prekey bundle (share / import)",
        "Իմ prekey bundle-ը (կիսվել / ներմուծել)",
    );
    c.add(
        "pk_bundle_notice",
        "Live from GET /api/messenger/prekeys. The bundle is public and identity-signed — secret prekey material never leaves this node. Importing a peer bundle lets new DMs to that peer use a one-time prekey (forward secrecy); the node verifies the signature and rejects stale or unverifiable bundles.",
        "Կենդանի տվյալ GET /api/messenger/prekeys-ից։ Bundle-ը հանրային է և ստորագրված ինքնությամբ՝ գաղտնի prekey նյութը երբեք չի լքում այս հանգույցը։ Հասակակցի bundle-ի ներմուծումը թույլ է տալիս նոր DM-ներին օգտագործել միանգամյա prekey (forward secrecy)․ հանգույցը ստուգում է ստորագրությունը և մերժում հնացած կամ չստուգվող bundle-ները։",
    );
    c.add(
        "pk_bundle_unavailable",
        "Prekey bundle unavailable (node not connected?): {message}",
        "Prekey bundle-ն անհասանելի է (հանգույցը միացած չէ՞)՝ {message}",
    );
    c.add(
        "pk_bundle_owner",
        "Bundle owner (AWE ID)",
        "Bundle-ի տերը (AWE ID)",
    );
    c.add("pk_bundle_signed_id", "Signed prekey", "Ստորագրված prekey");
    c.add(
        "pk_bundle_one_time",
        "One-time prekeys in bundle",
        "Միանգամյա prekey-ներ bundle-ում",
    );
    c.add("pk_bundle_low", "LOW — replenish", "ՔԻՉ Է — համալրիր");
    c.add(
        "pk_bundle_published",
        "Bundle published",
        "Bundle-ը հրապարակվել է",
    );
    c.add(
        "pk_bundle_peers",
        "Peer bundles known",
        "Հայտնի հասակակիցների bundle-ներ",
    );
    c.add("pk_bundle_peer", "Peer bundle", "Հասակակցի bundle");
    c.add(
        "pk_bundle_no_peers",
        "No peer prekey bundles known yet. DMs without a known bundle use the identity-sealed scheme and report forward_secrecy:false — nothing is claimed otherwise.",
        "Դեռ հասակակիցների prekey bundle-ներ հայտնի չեն։ Առանց հայտնի bundle-ի DM-ներն օգտագործում են ինքնությամբ կնքված սխեման և հաղորդում forward_secrecy:false՝ այլ բան չի պնդվում։",
    );
    c.add(
        "pk_bundle_share_label",
        "Share my bundle (copy this JSON to another node):",
        "Կիսվիր իմ bundle-ով (պատճենիր այս JSON-ը մեկ այլ հանգույցի համար)՝",
    );
    c.add(
        "pk_bundle_import_label",
        "Import a peer bundle (paste its JSON):",
        "Ներմուծիր հասակակցի bundle-ը (տեղադրիր նրա JSON-ը)՝",
    );
    c.add(
        "pk_bundle_import_btn",
        "Import bundle",
        "Ներմուծել bundle-ը",
    );
    c.add("pk_bundle_refresh", "Refresh", "Թարմացնել");
    c.add(
        "pk_bundle_import_ok",
        "Bundle imported and verified for owner {owner}.",
        "Bundle-ը ներմուծվել և ստուգվել է {owner} տիրոջ համար։",
    );
    c.add(
        "pk_bundle_import_fail",
        "Bundle import failed: {message}",
        "Bundle-ի ներմուծումը ձախողվեց՝ {message}",
    );

    // --- Resource admission check ------------------------------------------
    c.add(
        "ra_title",
        "Resource admission check",
        "Ռեսուրսների ընդունման ստուգում",
    );
    c.add(
        "ra_notice",
        "Asks this node (POST /api/resources/admit) whether a hypothetical remote request fits the owner caps above. This is a decision check only — nothing is reserved, admitted or started, and no task runs because of it.",
        "Հարցնում է այս հանգույցին (POST /api/resources/admit), թե արդյոք ենթադրյալ հեռակա հարցումը տեղավորվում է վերևի տիրոջ սահմաններում։ Սա միայն որոշման ստուգում է՝ ոչինչ չի ամրագրվում, չի ընդունվում և չի սկսվում, և ոչ մի առաջադրանք չի գործարկվում սրա պատճառով։",
    );
    c.add(
        "ra_cpu",
        "Requested CPU (% of one core)",
        "Հարցվող CPU (% մեկ միջուկից)",
    );
    c.add("ra_ram", "Requested RAM (MiB)", "Հարցվող RAM (MiB)");
    c.add(
        "ra_storage",
        "Requested storage (MiB)",
        "Հարցվող պահեստ (MiB)",
    );
    c.add(
        "ra_bandwidth",
        "Requested bandwidth (kbit/s)",
        "Հարցվող թողունակություն (կբիթ/վ)",
    );
    c.add("ra_check", "Check admission", "Ստուգել ընդունումը");
    c.add(
        "ra_checking",
        "Checking with the node…",
        "Ստուգվում է հանգույցի հետ…",
    );
    c.add(
        "ra_idle",
        "No check run yet. Enter a hypothetical request and press Check admission; the node's real decision will appear here.",
        "Դեռ ստուգում չի կատարվել։ Մուտքագրիր ենթադրյալ հարցումը և սեղմիր «Ստուգել ընդունումը»․ հանգույցի իրական որոշումը կհայտնվի այստեղ։",
    );
    c.add(
        "ra_admitted",
        "Admitted by the node's current owner caps: this request size fits. (Check only — no resources were reserved.)",
        "Ընդունվում է հանգույցի ընթացիկ տիրոջ սահմաններով․ այս չափի հարցումը տեղավորվում է։ (Միայն ստուգում է՝ ռեսուրսներ չեն ամրագրվել։)",
    );
    c.add(
        "ra_rejected_disabled",
        "Rejected: sharing is disabled by the owner, so this node admits no remote resource requests.",
        "Մերժված է․ կիսվելը անջատված է տիրոջ կողմից, այնպես որ այս հանգույցը չի ընդունում հեռակա ռեսուրսների հարցումներ։",
    );
    c.add(
        "ra_rejected_cap",
        "Rejected: the {dimension} request exceeds the owner's cap.",
        "Մերժված է․ {dimension} հարցումը գերազանցում է տիրոջ սահմանը։",
    );
    c.add(
        "ra_rejected_unknown",
        "Rejected by the node (reason: {reason}).",
        "Մերժված է հանգույցի կողմից (պատճառ՝ {reason})։",
    );
    c.add(
        "ra_unavailable",
        "Admission result unavailable: the node reply had no decision. No admission is claimed.",
        "Ընդունման արդյունքը հասանելի չէ․ հանգույցի պատասխանը որոշում չուներ։ Ընդունում չի պնդվում։",
    );
    c.add(
        "ra_fail",
        "Admission check failed (node not connected?): {message}. No decision is claimed.",
        "Ընդունման ստուգումը ձախողվեց (հանգույցը միացած չէ՞)՝ {message}։ Որոշում չի պնդվում։",
    );
    c.add(
        "ra_invalid",
        "Not checked: {message}",
        "Չի ստուգվել՝ {message}",
    );

    // --- Registered users (read-only registry view) ------------------------
    c.add("ur_title", "Registered users", "Գրանցված օգտատերեր");
    c.add(
        "ur_unavailable",
        "Registered users unavailable: the node did not return GET /api/users (not connected or endpoint error). No accounts are listed rather than invented.",
        "Գրանցված օգտատերերը հասանելի չեն․ հանգույցը չվերադարձրեց GET /api/users (միացած չէ կամ endpoint-ի սխալ)։ Հաշիվներ չեն ցուցադրվում՝ հորինելու փոխարեն։",
    );
    c.add(
        "ur_empty",
        "No user accounts are registered in this node's registry yet (sequence {sequence}). Registration is founder-signed and is not done from this screen.",
        "Այս հանգույցի ռեեստրում դեռ օգտատիրոջ հաշիվներ գրանցված չեն (հաջորդականություն՝ {sequence})։ Գրանցումը հիմնադրի ստորագրությամբ է և այս էկրանից չի կատարվում։",
    );
    c.add("ur_total", "Registered accounts", "Գրանցված հաշիվներ");
    c.add(
        "ur_active_suspended",
        "Active / suspended",
        "Ակտիվ / կասեցված",
    );
    c.add(
        "ur_sequence",
        "Registry sequence",
        "Ռեեստրի հաջորդականություն",
    );
    c.add("ur_registered", "registered {date}", "գրանցվել է {date}");
    c.add(
        "ur_notice",
        "Live founder-authoritative registry from GET /api/users, read-only here. A listed account is registered only — it does not mean the user is online or authenticated to this node, and viewing this panel registers or changes nothing.",
        "Կենդանի հիմնադրի լիազոր ռեեստր GET /api/users-ից, այստեղ միայն ընթերցման համար։ Ցուցադրված հաշիվը միայն գրանցված է՝ դա չի նշանակում, որ օգտատերը առցանց է կամ նույնականացված է այս հանգույցում, և այս վահանակը դիտելը ոչինչ չի գրանցում կամ փոխում։",
    );

    // --- Founder Control Center -------------------------------------------
    c.add(
        "fnd_hero_title",
        "Economy command",
        "Տնտեսության կառավարում",
    );
    c.add(
        "fnd_hero_sub",
        "Publish official AWENETwork tasks, review submissions personally, set the official ONECOIN price and settle store disputes. Every action is audit-logged.",
        "Հրապարակիր պաշտոնական AWENETwork առաջադրանքներ, անձամբ ստուգիր ներկայացումները, սահմանիր ONECOIN-ի պաշտոնական գինը և կարգավորիր խանութի վեճերը: Ամեն գործողություն գրանցվում է աուդիտում:",
    );
    c.add("fnd_page_title", "Founder Center", "Հիմնադրի կենտրոն");
    c.add("fnd_tab_overview", "Overview", "Ընդհանուր");
    c.add("fnd_tab_publish", "Publish task", "Հրապարակել առաջադրանք");
    c.add("fnd_tab_review", "Review work", "Ստուգել աշխատանքը");
    c.add("fnd_tab_price", "ONECOIN price", "ONECOIN գին");
    c.add("fnd_tab_suggestions", "Suggestions", "Առաջարկներ");
    c.add("fnd_tab_store", "Store orders", "Խանութի պատվերներ");
    c.add("fnd_tab_verifiers", "Verifiers", "Ստուգողներ");
    c.add("fnd_tab_passkey", "Security", "Անվտանգություն");
    c.add(
        "fnd_loading_overview",
        "Loading economy overview…",
        "Տնտեսության տվյալները բեռնվում են…",
    );
    c.add(
        "fnd_publish_title",
        "Publish official task",
        "Հրապարակել պաշտոնական առաջադրանք",
    );
    c.add(
        "fnd_publish_notice",
        "Only tasks published here are official. Set the reward and acceptance criteria before publishing; phase rewards must sum to the task reward when phases are used.",
        "Միայն այստեղ հրապարակված առաջադրանքներն են պաշտոնական: Սահմանիր պարգևը և ընդունման չափանիշները հրապարակելուց առաջ, փուլեր օգտագործելիս փուլային պարգևները պետք է գումարվեն առաջադրանքի պարգևին:",
    );
    c.add(
        "fnd_reward_ph",
        "Reward (ONECOIN, decimal)",
        "Պարգև (ONECOIN, տասնորդական)",
    );
    c.add(
        "fnd_team_check",
        "Allow team submissions",
        "Թույլատրել թիմային ներկայացումներ",
    );
    c.add(
        "fnd_skills_ph",
        "Required skills, comma separated (optional)",
        "Պահանջվող հմտություններ՝ բաժանված ստորակետով (ըստ ցանկության)",
    );
    c.add(
        "fnd_phases_ph",
        "Phases, one per line: name | acceptance criteria | reward ONECOIN (optional)",
        "Փուլեր՝ մեկական տողում՝ անվանում | ընդունման չափանիշ | պարգև ONECOIN (ըստ ցանկության)",
    );
    c.add("fnd_publish_btn", "Publish task", "Հրապարակել առաջադրանքը");
    c.add(
        "fnd_review_title",
        "Submitted work",
        "Ներկայացված աշխատանքներ",
    );
    c.add(
        "fnd_review_notice",
        "Approve to mint the reward (idempotent, audited). Reject or request revision with a reason; the contributor can resubmit after a revision request.",
        "Հաստատիր՝ պարգևը թողարկելու համար (իդեմպոտենտ, աուդիտավորված): Մերժիր կամ ուղղման պահանջ ներկայացրու՝ պատճառով, մասնակիցը կարող է կրկին ներկայացնել ուղղման պահանջից հետո:",
    );
    c.add(
        "fnd_loading_review",
        "Loading submissions…",
        "Ներկայացումները բեռնվում են…",
    );
    c.add(
        "fnd_price_title",
        "Official ONECOIN price",
        "ONECOIN-ի պաշտոնական գինը",
    );
    c.add(
        "fnd_price_notice",
        "The official price is an internal policy reference only; it does not guarantee external exchange or redemption. Sellers price their own products in ONECOIN separately.",
        "Պաշտոնական գինը միայն ներքին քաղաքականության հղում է, այն երաշխավորում չի տալիս արտաքին փոխանակում կամ մարում: Վաճառողներն իրենց ապրանքները ONECOIN-ով գնակշռում են առանձին:",
    );
    c.add(
        "fnd_price_ph",
        "New official price (USD cents)",
        "Նոր պաշտոնական գին (USD ցենտ)",
    );
    c.add(
        "fnd_effective_ph",
        "Effective at (unix seconds, optional = now)",
        "Ուժի մեջ է մտնում (unix վայրկյան, դատարկ = հիմա)",
    );
    c.add(
        "fnd_price_reason_ph",
        "Public reason (required)",
        "Հրապարակային պատճառ (պարտադիր)",
    );
    c.add(
        "fnd_set_price",
        "Set official price",
        "Սահմանել պաշտոնական գինը",
    );
    c.add(
        "fnd_price_required",
        "A positive price and a public reason are required.",
        "Դրական գինը և հրապարակային պատճառը պարտադիր են:",
    );
    c.add(
        "fnd_price_ok",
        "Official price set: sequence #{id}. Recorded and audit-logged.",
        "Պաշտոնական գինը սահմանված է՝ հաջորդականություն #{id}: Գրանցված և աուդիտավորված է:",
    );
    c.add(
        "fnd_price_fail",
        "Price change failed: {message}",
        "Գնի փոփոխումը ձախողվեց՝ {message}",
    );
    c.add("fnd_price_history", "Price history", "Գների պատմություն");
    c.add(
        "fnd_sug_title",
        "Community suggestions",
        "Համայնքի առաջարկներ",
    );
    c.add(
        "fnd_sug_notice",
        "Suggestions become official only when you approve and publish them.",
        "Առաջարկները պաշտոնական են դառնում միայն քո հաստատմամբ ու հրապարակմամբ:",
    );
    c.add(
        "fnd_loading_sug",
        "Loading suggestions…",
        "Առաջարկները բեռնվում են…",
    );
    c.add(
        "fnd_store_title",
        "Store orders and disputes",
        "Խանութի պատվերներ և վեճեր",
    );
    c.add(
        "fnd_store_notice",
        "Escrowed orders are released to the seller only after the buyer confirms delivery. Disputes are settled by the founder; refunds return the escrow to the buyer.",
        "Էսքրոուի պատվերները վաճառողին են փոխանցվում միայն գնորդի առաքման հաստատումից հետո: Վեճերը կարգավորում է հիմնադիրը, վերադարձները էսքրուն վերադարձնում են գնորդին:",
    );
    c.add(
        "fnd_loading_store",
        "Loading store orders…",
        "Խանութի պատվերները բեռնվում են…",
    );
    c.add(
        "fnd_passkey_title",
        "Founder security (WebAuthn passkeys)",
        "Հիմնադրի անվտանգություն (WebAuthn բանալիներ)",
    );
    c.add(
        "fnd_passkey_notice",
        "Enroll a browser passkey (Ed25519) from this UI origin (localhost:41800). Once a passkey is enrolled, every founder mutation requires a fresh MFA step-up session in addition to the founder key.",
        "Գրանցիր բրաուզերային բանալին (Ed25519) այս UI-ի ծագումից (localhost:41800): Բանալի գրանցվելուց հետո հիմնադրի ամեն փոփոխություն պահանջում է թարմ MFA ստուգման նիստ՝ հիմնադրի բանլուն զուգահեռ:",
    );
    c.add(
        "fnd_loading_passkey",
        "Loading security state…",
        "Անվտանգության վիճակը բեռնվում է…",
    );
    c.add(
        "fnd_passkey_label_ph",
        "Label (optional, e.g. laptop key)",
        "Անվանում (ըստ ցանկության, օրինակ՝ լափթոփի բանալի)",
    );
    c.add("fnd_enroll", "Enroll passkey", "Գրանցել բանալին");
    c.add("fnd_stepup", "Start MFA step-up", "MFA ստուգում");
    c.add(
        "fnd_no_passkey",
        "No passkey enrolled yet. The founder key alone currently authorizes founder mutations.",
        "Դեռ բանալի գրանցված չէ: Ներկայումս միայն հիմնադրի բանալին է լիազորում հիմնադրի փոփոխությունները:",
    );
    c.add("fnd_enrolled_at", "enrolled {date}", "գրանցված {date}");
    c.add(
        "fnd_mfa_active",
        "MFA step-up session active until {date}.",
        "MFA ստուգման նիստն ակտիվ է մինչև {date}:",
    );
    c.add(
        "fnd_mfa_none",
        "No active MFA session.",
        "Ակտիվ MFA նիստ չկա:",
    );
    c.add(
        "fnd_mfa_required_note",
        "Founder mutations require a step-up first.",
        "Հիմնադրի փոփոխությունները նախ պահանջում են MFA ստուգում:",
    );
    c.add(
        "fnd_passkey_state_fail",
        "Security state unavailable: {message}",
        "Անվտանգության վիճակն անհասանելի է՝ {message}",
    );
    c.add(
        "fnd_webauthn_missing",
        "This browser does not expose WebAuthn; enroll from a WebAuthn-capable browser on the node UI origin.",
        "Այս բրաուզերը WebAuthn չունի, գրանցիր WebAuthn-ով բրաուզերից՝ հանգույցի UI-ի ծագումից:",
    );
    c.add(
        "fnd_passkey_ok",
        "Passkey enrolled: {label}. Founder mutations now require a fresh MFA step-up.",
        "Բանալին գրանցված է՝ {label}: Հիմնադրի փոփոխություններն այժմ պահանջում են թարմ MFA ստուգում:",
    );
    c.add(
        "fnd_enroll_fail",
        "Enrollment failed: {message}",
        "Գրանցումը ձախողվեց՝ {message}",
    );
    c.add(
        "fnd_webauthn_missing_short",
        "This browser does not expose WebAuthn.",
        "Այս բրաուզերը WebAuthn չունի:",
    );
    c.add(
        "fnd_stepup_ok",
        "MFA step-up complete. Session active until {date}.",
        "MFA ստուգումն ավարտված է: Նիստն ակտիվ է մինչև {date}:",
    );
    c.add(
        "fnd_stepup_fail",
        "Step-up failed: {message}",
        "Ստուգումը ձախողվեց՝ {message}",
    );
    c.add(
        "fnd_verifier_title",
        "Verifier certificates",
        "Ստուգողների վկայականներ",
    );
    c.add(
        "fnd_verifier_notice",
        "Founder-only: renew an enrolled verifier's certificate (fresh issued/expires window), including expired or legacy no-expiry certificates. Retired or never-enrolled verifiers cannot be renewed. If a passkey is enrolled, complete the MFA step-up in the Security tab first. Testnet accounting only — renewal pays nothing and creates no spendable balance.",
        "Միայն հիմնադրի համար՝ թարմացրու գրանցված ստուգողի վկայականը (նոր թողարկման/ավարտի պատուհան), այդ թվում՝ ժամկետանց կամ հին՝ առանց ժամկետի վկայականները։ Դադարեցված կամ երբեք չգրանցված ստուգողները չեն կարող թարմացվել։ Եթե passkey է գրանցված, նախ անցիր MFA ստուգումը «Անվտանգություն» ներդիրում։ Միայն testnet հաշվառում՝ թարմացումը ոչինչ չի վճարում և ծախսվող մնացորդ չի ստեղծում։",
    );
    c.add(
        "fnd_loading_verifiers",
        "Loading verifier enrollment…",
        "Ստուգողների գրանցումը բեռնվում է…",
    );
    c.add(
        "fnd_verifier_unavailable",
        "Verifier enrollment unavailable — node not connected, so no verifier state is shown: {message}",
        "Ստուգողների գրանցումն անհասանելի է՝ հանգույցը միացված չէ, ուստի ստուգողների վիճակ չի ցուցադրվում՝ {message}",
    );
    c.add("fnd_verifier_network", "Network", "Ցանց");
    c.add(
        "fnd_verifier_payout_status",
        "Payout status",
        "Վճարման կարգավիճակ",
    );
    c.add(
        "fnd_verifier_spendable",
        "Spendable balance",
        "Ծախսվող մնացորդ",
    );
    c.add(
        "fnd_verifier_not_spendable",
        "No — testnet accounting only, not paid",
        "Ոչ՝ միայն testnet հաշվառում, չվճարված",
    );
    c.add("fnd_verifier_unknown", "unknown", "անհայտ");
    c.add(
        "fnd_verifier_active",
        "Approved verifiers (active)",
        "Հաստատված ստուգողներ (ակտիվ)",
    );
    c.add("fnd_verifier_pending", "Pending requests", "Սպասող հայտեր");
    c.add(
        "fnd_verifier_local_cert",
        "This node's certificate",
        "Այս հանգույցի վկայականը",
    );
    c.add(
        "fnd_verifier_local_cert_expires",
        "This node's certificate expires",
        "Այս հանգույցի վկայականի ավարտը",
    );
    c.add(
        "fnd_verifier_empty",
        "No verifier enrollment records yet. A verifier must request enrollment and be approved before its certificate can be renewed.",
        "Ստուգողների գրանցման գրառումներ դեռ չկան։ Ստուգողը պետք է հայտ ներկայացնի և հաստատվի, նախքան նրա վկայականը թարմացնելը։",
    );
    c.add(
        "fnd_verifier_renew",
        "Renew certificate",
        "Թարմացնել վկայականը",
    );
    c.add(
        "fnd_verifier_not_approved",
        "Renewal is available only for approved, enrolled verifiers.",
        "Թարմացումը հասանելի է միայն հաստատված, գրանցված ստուգողների համար։",
    );
    c.add(
        "fnd_verifier_key_ph",
        "Verifier public key (64 hex)",
        "Ստուգողի հանրային բանալի (64 hex)",
    );
    c.add(
        "fnd_verifier_key_required",
        "Enter the verifier's public key as exactly 64 hex characters — nothing was sent.",
        "Մուտքագրիր ստուգողի հանրային բանալին ճշգրտորեն 64 hex նիշով՝ ոչինչ չի ուղարկվել։",
    );
    c.add(
        "fnd_verifier_renewing",
        "Renewing certificate…",
        "Վկայականը թարմացվում է…",
    );
    c.add(
        "fnd_verifier_renew_ok",
        "Certificate renewed for verifier {verifier}… — status {status}, expires {expires}. Testnet only, not paid.",
        "Վկայականը թարմացված է {verifier}… ստուգողի համար՝ կարգավիճակ {status}, ավարտ {expires}։ Միայն testnet, չվճարված։",
    );
    c.add(
        "fnd_verifier_renew_fail",
        "Renewal refused/unavailable — the certificate was not renewed: {message}",
        "Թարմացումը մերժվեց/անհասանելի է՝ վկայականը չի թարմացվել՝ {message}",
    );
    c.add(
        "fnd_verifier_renew_mfa",
        "Renewal refused — founder MFA required: complete a passkey step-up in the Security tab first. The certificate was not renewed.",
        "Թարմացումը մերժվեց՝ պահանջվում է հիմնադրի MFA՝ նախ անցիր passkey ստուգումը «Անվտանգություն» ներդիրում։ Վկայականը չի թարմացվել։",
    );
    c.add("fnd_verifier_refresh", "Refresh list", "Թարմացնել ցանկը");
    c.add("fnd_overview_price", "Official price", "Պաշտոնական գին");
    c.add(
        "fnd_overview_internal",
        "Internal reference",
        "Ներքին հղում",
    );
    c.add("fnd_overview_issued", "Issued", "Թողարկված");
    c.add(
        "fnd_overview_matches",
        "Matches ledger exactly",
        "Ճիշտ համընկնում է գրքի հետ",
    );
    c.add(
        "fnd_overview_circulating",
        "Circulating",
        "Շրջանառության մեջ",
    );
    c.add(
        "fnd_overview_escrow",
        "Escrow held: {amount}",
        "Էսքրոուում՝ {amount}",
    );
    c.add(
        "fnd_overview_task_rewards",
        "Task rewards",
        "Առաջադրանքների պարգևներ",
    );
    c.add(
        "fnd_overview_resource",
        "Resource: {amount}",
        "Ռեսուրս՝ {amount}",
    );
    c.add("fnd_overview_store_volume", "Store volume", "Խանութի ծավալ");
    c.add(
        "fnd_overview_seller_income",
        "Seller income: {amount}",
        "Վաճառողի եկամուտ՝ {amount}",
    );
    c.add(
        "fnd_overview_inflation",
        "Inflation risk (30d)",
        "Գնաճային ռիսկ (30 օր)",
    );
    c.add(
        "fnd_overview_treasury_entries",
        "Treasury entries: {count}",
        "Գանձապետական գրառումներ՝ {count}",
    );
    c.add("fnd_overview_tasks", "Tasks", "Առաջադրանքներ");
    c.add(
        "fnd_overview_submissions",
        "Submissions: {count}",
        "Ներկայացումներ՝ {count}",
    );
    c.add(
        "fnd_overview_suggestions",
        "Suggestions: {count}",
        "Առաջարկներ՝ {count}",
    );
    c.add("fnd_overview_store", "Store", "Խանութ");
    c.add(
        "fnd_overview_orders",
        "Orders: {count}",
        "Պատվերներ՝ {count}",
    );
    c.add(
        "fnd_overview_fee",
        "Fee: {bps} bps",
        "Միջնորդավճար՝ {bps} բազային կետ",
    );
    c.add(
        "fnd_audit_log",
        "Founder audit log (latest first)",
        "Հիմնադրի աուդիտի մատյան (նորերը սկզբում)",
    );
    c.add(
        "fnd_overview_unavailable",
        "Overview unavailable: {message}",
        "Ընդհանուր տվյալներն անհասանելի են՝ {message}",
    );
    c.add("fnd_contributor", "contributor {id}", "մասնակից {id}");
    c.add("fnd_note", "Note:", "Գրառում՝");
    c.add(
        "fnd_reason_ph",
        "Reason (required for reject/revise)",
        "Պատճառ (պարտադիր մերժման/ուղղման համար)",
    );
    c.add("fnd_approve_pay", "Approve & pay", "Հաստատել և վճարել");
    c.add("fnd_team_payout", "Team payout", "Թիմային վճարում");
    c.add("fnd_reject", "Reject", "Մերժել");
    c.add("fnd_revise", "Request revision", "Պահանջել ուղղում");
    c.add(
        "fnd_split_ph",
        "Team split, one per line: AWE_ID (64 hex) | ONECOIN amount",
        "Թիմի բաշխում՝ մեկական տողում՝ AWE_ID (64 hex) | ONECOIN գումար",
    );
    c.add(
        "fnd_no_submissions",
        "No submissions awaiting review.",
        "Ստուգման սպասող ներկայացումներ չկան:",
    );
    c.add(
        "fnd_approved_paid",
        "Approved. Paid: {amount}",
        "Հաստատված է: Վճարված՝ {amount}",
    );
    c.add(
        "fnd_approve_fail",
        "Approve failed: {message}",
        "Հաստատումը ձախողվեց՝ {message}",
    );
    c.add(
        "fnd_reason_required",
        "A reason is required.",
        "Պատճառը պարտադիր է:",
    );
    c.add(
        "fnd_reject_fail",
        "Reject failed: {message}",
        "Մերժումը ձախողվեց՝ {message}",
    );
    c.add(
        "fnd_revise_fail",
        "Revise failed: {message}",
        "Ուղղման պահանջը ձախողվեց՝ {message}",
    );
    c.add(
        "fnd_team_ok",
        "Team payout done: {amount}",
        "Թիմային վճարումն ավարտված է՝ {amount}",
    );
    c.add(
        "fnd_team_fail",
        "Team payout failed: {message}",
        "Թիմային վճարումը ձախողվեց՝ {message}",
    );
    c.add(
        "fnd_review_unavailable",
        "Review queue unavailable: {message}",
        "Ստուգման հերթն անհասանելի է՝ {message}",
    );
    c.add("fnd_by", "by {id}", "{id} կողմից");
    c.add(
        "fnd_approve_publish",
        "Approve & publish as official task",
        "Հաստատել և հրապարակել որպես պաշտոնական առաջադրանք",
    );
    c.add(
        "fnd_no_suggestions",
        "No pending suggestions.",
        "Սպասող առաջարկներ չկան:",
    );
    c.add(
        "fnd_published_task",
        "Published as task #{id}",
        "Հրապարակված է որպես առաջադրանք #{id}",
    );
    c.add(
        "fnd_suggestions_unavailable",
        "Suggestions unavailable: {message}",
        "Առաջարկներն անհասանելի են՝ {message}",
    );
    c.add(
        "fnd_rule_refund",
        "Rule: refund buyer",
        "Որոշում՝ վերադարձ գնորդին",
    );
    c.add(
        "fnd_rule_release",
        "Rule: release to seller",
        "Որոշում՝ փոխանցում վաճառողին",
    );
    c.add("fnd_refund_btn", "Founder refund", "Հիմնադրի վերադարձ");
    c.add(
        "fnd_no_orders",
        "No store orders yet.",
        "Դեռ խանութի պատվերներ չկան:",
    );
    c.add(
        "fnd_settled",
        "Dispute settled: {amount}",
        "Վեճը կարգավորված է՝ {amount}",
    );
    c.add(
        "fnd_resolve_fail",
        "Resolve failed: {message}",
        "Կարգավորումը ձախողվեց՝ {message}",
    );
    c.add(
        "fnd_refunded",
        "Refunded: {amount}",
        "Վերադարձված է՝ {amount}",
    );
    c.add(
        "fnd_refund_fail",
        "Refund failed: {message}",
        "Վերադարձը ձախողվեց՝ {message}",
    );
    c.add(
        "fnd_store_unavailable",
        "Store orders unavailable: {message}",
        "Խանութի պատվերներն անհասանելի են՝ {message}",
    );
    c.add(
        "fnd_publish_ok",
        "Published as official task #{id}. It is now visible on the AWENETwork board.",
        "Հրապարակված է որպես պաշտոնական առաջադրանք #{id}: Այժմ երևում է AWENETwork վահանակում:",
    );
    c.add(
        "fnd_publish_fail",
        "Publish failed: {message}",
        "Հրապարակումը ձախողվեց՝ {message}",
    );
    c.add(
        "fnd_not_founder",
        "This AWE ID is not the AWENET founder. The Founder Control Center is available only to the founder identity installed at economy genesis.",
        "Այս AWE ID-ն AWENET-ի հիմնադիրը չէ: Հիմնադրի կառավարման կենտրոնը հասանելի է միայն տնտեսության գենեզիսում տեղադրված հիմնադրի ինքնությանը:",
    );

    // --- ONECOIN wallet ----------------------------------------------------
    c.add("oc_hero_title", "Network economy", "Ցանցի տնտեսություն");
    c.add(
        "oc_hero_sub",
        "Signed ONECOIN wallet transfers, resource rewards and P2P exchange offers.",
        "Ստորագրված ONECOIN դրամապանակի փոխանցումներ, ռեսուրսային պարգևներ և P2P փոխանակման առաջարկներ:",
    );
    c.add("oc_page_title", "ONECOIN", "ONECOIN");
    c.add("oc_wallet", "Wallet", "Դրամապանակ");
    c.add("oc_connecting", "Connecting…", "Միանում է…");
    c.add("oc_loading_aweid", "Loading AWE ID", "AWE ID-ն բեռնվում է");
    c.add("oc_tier", "Tier", "Մակարդակ");
    c.add("oc_loading", "Loading…", "Բեռնվում է…");
    c.add(
        "oc_contribution_verified",
        "Verified resource contribution",
        "Ստուգված ռեսուրսային ներդրում",
    );
    c.add("oc_fee", "ONEBANK fee", "ONEBANK միջնորդավճար");
    c.add("oc_fee_config", "Configurable 0–5%", "Կարգավորվող 0–5%");
    c.add("oc_exchange", "Exchange", "Փոխանակում");
    c.add(
        "oc_fiat_rail",
        "External fiat settlement rail",
        "Արտաքին ֆիատ կարգավորման ուղի",
    );
    c.add("oc_official_price", "Official price", "Պաշտոնական գին");
    c.add(
        "oc_price_reference",
        "Founder-set internal reference",
        "Հիմնադրի սահմանած ներքին հղում",
    );
    c.add("oc_tab_exchange", "Exchange", "Փոխանակում");
    c.add("oc_tab_rewards", "Rewards", "Պարգևներ");
    c.add("oc_tab_tiers", "Tiers", "Մակարդակներ");
    c.add(
        "oc_recipient_ph",
        "Recipient AWE ID (64 hex)",
        "Ստացողի AWE ID (64 hex)",
    );
    c.add("oc_amount_ph", "ONECOIN amount", "ONECOIN գումար");
    c.add("oc_memo_ph", "Memo", "Գրառում");
    c.add("oc_send", "Send ONECOIN", "Ուղարկել ONECOIN");
    c.add("oc_receive", "Receive (QR)", "Ստանալ (QR)");
    c.add("oc_scan", "Scan to pay", "Սկանավորել վճարելու համար");
    c.add(
        "oc_wallet_notice",
        "Private identity material remains in the existing AWENET vault. QR receiving shares your AWE ID; Scan to pay reads a recipient AWE ID QR with the camera where the browser supports it.",
        "Անձնական ինքնության նյութը մնում է AWENET պահոցում: QR ստացումը կիսվում է քո AWE ID-ով, իսկ Scan to pay-ը տեսախցիկով կարդում է ստացողի AWE ID QR-ը՝ այն բրաուզերներում, որտեղ դա սատարվում է:",
    );
    c.add(
        "oc_send_required",
        "Recipient and positive amount are required.",
        "Ստացողը և դրական գումարը պարտադիր են:",
    );
    c.add(
        "oc_send_ok",
        "Transfer accepted: {id}",
        "Փոխանցումն ընդունված է՝ {id}",
    );
    c.add(
        "oc_send_fail",
        "Transfer rejected/backend unavailable: {message}",
        "Փոխանցումը մերժվեց/հանգույցն անհասանելի է՝ {message}",
    );
    c.add("oc_create_offer", "Create P2P offer", "Ստեղծել P2P առաջարկ");
    c.add("oc_sell_onecoin", "Sell ONECOIN", "Վաճառել ONECOIN");
    c.add("oc_buy_onecoin", "Buy ONECOIN", "Գնել ONECOIN");
    c.add(
        "oc_fiat_price_ph",
        "Fiat price / coin",
        "Ֆիատ գին / մետաղադրամ",
    );
    c.add("oc_publish_offer", "Publish offer", "Հրապարակել առաջարկը");
    c.add(
        "oc_exchange_notice",
        "ONEBANK records the ONECOIN order; actual fiat transfer must use the selected external payment rail.",
        "ONEBANK-ը գրանցում է ONECOIN պատվերը, իսկ իրական ֆիատ փոխանցումը պետք է կատարվի ընտրված արտաքին վճարման ուղիով:",
    );
    c.add("oc_offers", "Offers", "Առաջարկներ");
    c.add("oc_offer_ok", "Published: {id}", "Հրապարակված է՝ {id}");
    c.add(
        "oc_offer_positive",
        "Amount and price must be positive.",
        "Գումարը և գինը պետք է դրական լինեն:",
    );
    c.add(
        "oc_offer_offline",
        "Exchange node unavailable; saved locally until the node reconnects.",
        "Փոխանակման հանգույցն անհասանելի է, առաջարկը պահպանված է տեղայնորեն մինչև հանգույցի վերամիացումը:",
    );
    c.add(
        "oc_rewards_title",
        "Contribution rewards",
        "Ներդրման պարգևներ",
    );
    c.add(
        "oc_rewards_notice",
        "Reward = verified resource contribution + availability + actual utilization. BASIC minimum: 10 ONECOIN/month. NET+ minimum: 40–50 ONECOIN/month.",
        "Պարգև = ստուգված ռեսուրսային ներդրում + հասանելիություն + իրական օգտագործում: BASIC նվազագույնը՝ 10 ONECOIN/ամիս: NET+ նվազագույնը՝ 40–50 ONECOIN/ամիս:",
    );
    c.add("oc_storage_ph", "Storage GB", "Պահեստ GB");
    c.add("oc_cpu_ph", "CPU cores", "CPU միջուկներ");
    c.add("oc_ram_ph", "RAM GB", "RAM GB");
    c.add("oc_gpu_ph", "GPU units", "GPU միավորներ");
    c.add("oc_bw_ph", "Bandwidth TB/day", "Թողունակություն TB/օր");
    c.add("oc_usage_ph", "Utilization %", "Օգտագործում %");
    c.add("oc_calculate", "Calculate estimate", "Հաշվել գնահատականը");
    c.add(
        "oc_calc_state",
        "Informational estimate until a signed contribution receipt is accepted.",
        "Տեղեկատվական գնահատական է մինչև ստորագրված ներդրման անդորագրի ընդունումը:",
    );
    c.add(
        "oc_calc_result",
        "Estimated tier: {tier}. Illustrative reward: {amount} ONECOIN/month. Final reward requires signed usage receipts.",
        "Գնահատված մակարդակ՝ {tier}: Օրինակելի պարգև՝ {amount} ONECOIN/ամիս: Վերջնական պարգևը պահանջում է ստորագրված օգտագործման անդորագրեր:",
    );
    c.add("oc_account_title", "33ID one account", "33ID մեկ հաշիվ");
    c.add(
        "oc_account_notice",
        "One account for all AWE programs. This node enrolls AWENET under your local account root; other programs appear only after their own keys consent. Linked-local-only: not approved, not authentication.",
        "Մեկ հաշիվ բոլոր AWE ծրագրերի համար: Այս հանգույցը AWENET-ը գրանցում է ձեր տեղական հաշվի արմատի տակ. մյուս ծրագրերը կհայտնվեն միայն իրենց բանալիների համաձայնությունից հետո: Միայն տեղական կապ՝ ոչ հաստատված, ոչ նույնականացում:",
    );
    c.add(
        "oc_account_loading",
        "Loading account from the node…",
        "Հաշիվը բեռնվում է հանգույցից…",
    );
    c.add(
        "oc_account_offline",
        "Account unavailable — node not connected, so no account is shown: {message}",
        "Հաշիվն անհասանելի է՝ հանգույցը միացված չէ, ուստի հաշիվ չի ցուցադրվում՝ {message}",
    );
    c.add("oc_account_id", "Account ID", "Հաշվի ID");
    c.add("oc_account_status", "Status", "Կարգավիճակ");
    c.add("oc_account_enrolled", "Enrolled", "Գրանցված");
    c.add("oc_account_missing", "Not enrolled yet", "Դեռ գրանցված չէ");
    c.add(
        "oc_account_expires",
        "Manifest expires",
        "Մանիֆեստը լրանում է",
    );
    c.add("oc_account_unknown", "unknown", "անհայտ");
    c.add(
        "oc_enroll_title",
        "Enroll another program",
        "Գրանցել մեկ այլ ծրագիր",
    );
    c.add(
        "oc_enroll_notice",
        "Invite another AWE program to link under this account: create an invite, give it to that program, paste its signed bundle back, then countersign. To consent here instead, first fetch this node's announcement, then paste the other program's invite and create the bundle. Linked-local-only: not approval, not authentication.",
        "Հրավիրեք մեկ այլ AWE ծրագիր կապվել այս հաշվի տակ. ստեղծեք հրավեր, տվեք այն այդ ծրագրին, տեղադրեք նրա ստորագրված փաթեթը և համաստորագրեք: Այստեղ համաձայնելու համար նախ ստացեք այս հանգույցի հայտարարությունը, ապա տեղադրեք մյուս ծրագրի հրավերը և ստեղծեք փաթեթը: Միայն տեղական կապ՝ ոչ հաստատված, ոչ նույնականացում:",
    );
    c.add("oc_enroll_invite_btn", "Create invite", "Ստեղծել հրավեր");
    c.add(
        "oc_enroll_announce_btn",
        "Fetch my announcement",
        "Ստանալ իմ հայտարարությունը",
    );
    c.add(
        "oc_enroll_bundle_btn",
        "Consent (create bundle)",
        "Համաձայնել (ստեղծել փաթեթ)",
    );
    c.add(
        "oc_enroll_assemble_btn",
        "Countersign bundle",
        "Համաստորագրել փաթեթը",
    );
    c.add(
        "oc_enroll_text_ph",
        "Invite / bundle JSON appears here; paste the other program's invite or bundle here",
        "Հրավերի / փաթեթի JSON-ը կհայտնվի այստեղ. տեղադրեք մյուս ծրագրի հրավերը կամ փաթեթը այստեղ",
    );
    c.add(
        "oc_enroll_invite_ok",
        "Invite for {project} created. Give the invite JSON to that program, then paste its bundle here and countersign.",
        "{project}-ի հրավերը ստեղծված է: Տվեք հրավերի JSON-ը այդ ծրագրին, ապա տեղադրեք նրա փաթեթը այստեղ և համաստորագրեք:",
    );
    c.add(
        "oc_enroll_announce_ok",
        "Announcement fetched. Now ask the other program to invite AWENET, paste its invite here, and consent.",
        "Հայտարարությունը ստացված է: Այժմ խնդրեք մյուս ծրագրին հրավիրել AWENET, տեղադրեք նրա հրավերը այստեղ և համաձայնեք:",
    );
    c.add(
        "oc_enroll_bundle_ok",
        "Bundle created. Give the bundle JSON back to the inviting program to countersign.",
        "Փաթեթը ստեղծված է: Վերադարձրեք փաթեթի JSON-ը հրավիրող ծրագրին համաստորագրման համար:",
    );
    c.add(
        "oc_enroll_assemble_ok",
        "Countersigned. The manifest above now enrolls every consenting program; the rest remain not enrolled.",
        "Համաստորագրված է: Վերևի մանիֆեստն այժմ գրանցում է բոլոր համաձայնած ծրագրերը. մնացածը դեռ գրանցված չեն:",
    );
    c.add(
        "oc_holder_consent_btn",
        "Approve enrollments (holder consent)",
        "Հաստատել գրանցումները (տիրոջ համաձայնություն)",
    );
    c.add(
        "oc_holder_consent_ok",
        "Holder consent signed. The manifest now carries your local approval of exactly its enrollments; this is not third-party approval or authentication.",
        "Տիրոջ համաձայնությունը ստորագրված է: Մանիֆեստն այժմ կրում է ձեր տեղական հաստատումը հենց իր գրանցումների համար. սա երրորդ կողմի հաստատում կամ նույնականացում չէ:",
    );
    c.add(
        "oc_holder_consent_state",
        "Holder consent: {status} for {projects} (local approval by the account holder only; not authentication)",
        "Տիրոջ համաձայնություն՝ {status}՝ {projects}-ի համար (միայն հաշվի տիրոջ տեղական հաստատում. նույնականացում չէ)",
    );
    c.add(
        "oc_enroll_announce_first",
        "Fetch this node's announcement first, before the other program issues its invite.",
        "Նախ ստացեք այս հանգույցի հայտարարությունը, մինչև մյուս ծրագիրը հրավեր կտա:",
    );
    c.add(
        "oc_enroll_invite_first",
        "Create an invite first, then paste the invited program's bundle.",
        "Նախ ստեղծեք հրավեր, ապա տեղադրեք հրավիրված ծրագրի փաթեթը:",
    );
    c.add(
        "oc_enroll_parse_fail",
        "That is not valid JSON. Paste the exact invite or bundle JSON.",
        "Դա վավեր JSON չէ: Տեղադրեք հրավերի կամ փաթեթի ճշգրիտ JSON-ը:",
    );
    c.add(
        "oc_enroll_fail",
        "Enrollment step refused: {message}",
        "Գրանցման քայլը մերժվել է՝ {message}",
    );
    c.add(
        "oc_contrib_title",
        "Measured contribution (testnet)",
        "Չափված ներդրում (testnet)",
    );
    c.add(
        "oc_contrib_notice",
        "Testnet accrual accounting only: measured storage, bytes served and uptime. Accrued atoms are not paid and are not a spendable ONECOIN balance; settlement requires the multi-signal verifier path.",
        "Միայն testnet հաշվառում՝ չափված պահեստ, մատուցված բայթեր և աշխատաժամանակ: Հաշվառված ատոմները չեն վճարվել և ծախսելի ONECOIN մնացորդ չեն. հաշվարկը պահանջում է բազմազդանշան ստուգման ուղին:",
    );
    c.add(
        "oc_contrib_loading",
        "Loading measured contribution from the node…",
        "Չափված ներդրումը բեռնվում է հանգույցից…",
    );
    c.add(
        "oc_contrib_offline",
        "Contribution accounting unavailable — node not connected, so no figures are shown: {message}",
        "Ներդրման հաշվառումն անհասանելի է՝ հանգույցը միացված չէ, ուստի թվեր չեն ցուցադրվում՝ {message}",
    );
    c.add("oc_contrib_refresh", "Refresh", "Թարմացնել");
    c.add(
        "oc_contrib_accrue",
        "Accrue this period (testnet)",
        "Հաշվառել այս ժամանակահատվածը (testnet)",
    );
    c.add(
        "oc_contrib_accruing",
        "Accruing measured period…",
        "Չափված ժամանակահատվածը հաշվառվում է…",
    );
    c.add(
        "oc_contrib_accrued_ok",
        "Period accrued on testnet (not paid, not spendable). Total accrued: {atoms} testnet atoms in {entries} entries.",
        "Ժամանակահատվածը հաշվառված է testnet-ում (չվճարված, ոչ ծախսելի): Ընդհանուր հաշվառված՝ {atoms} testnet ատոմ, {entries} գրառում:",
    );
    c.add(
        "oc_contrib_accrue_fail",
        "Accrual refused/unavailable — nothing was accrued: {message}",
        "Հաշվառումը մերժվեց/անհասանելի է՝ ոչինչ չի հաշվառվել՝ {message}",
    );
    c.add("oc_contrib_network", "Network", "Ցանց");
    c.add(
        "oc_contrib_payout_status",
        "Payout status",
        "Վճարման կարգավիճակ",
    );
    c.add(
        "oc_contrib_spendable",
        "Spendable balance?",
        "Ծախսելի մնացորդ՞",
    );
    c.add(
        "oc_contrib_not_spendable",
        "No — testnet accrual only",
        "Ոչ՝ միայն testnet հաշվառում",
    );
    c.add(
        "oc_contrib_spendable_yes",
        "Yes (per node)",
        "Այո (հանգույցի համաձայն)",
    );
    c.add("oc_contrib_unknown", "unknown", "անհայտ");
    c.add("oc_contrib_node", "Node", "Հանգույց");
    c.add(
        "oc_contrib_period",
        "Measured period",
        "Չափված ժամանակահատված",
    );
    c.add(
        "oc_contrib_stored",
        "Stored bytes (confirmed on disk)",
        "Պահված բայթեր (հաստատված սկավառակի վրա)",
    );
    c.add(
        "oc_contrib_served",
        "Bytes served to peers",
        "Հանգույցներին մատուցված բայթեր",
    );
    c.add(
        "oc_contrib_uptime",
        "Node uptime",
        "Հանգույցի աշխատաժամանակ",
    );
    c.add("oc_contrib_not_measured", "not measured", "չի չափվել");
    c.add("oc_contrib_bytes", "{count} bytes", "{count} բայթ");
    c.add("oc_contrib_seconds", "{count} s", "{count} վ");
    c.add(
        "oc_contrib_atoms",
        "{count} testnet atoms",
        "{count} testnet ատոմ",
    );
    c.add(
        "oc_contrib_preview",
        "Accrual preview for this period",
        "Այս ժամանակահատվածի հաշվառման նախադիտում",
    );
    c.add(
        "oc_contrib_preview_unavailable",
        "No accrual preview — measurement incomplete: {message}",
        "Հաշվառման նախադիտում չկա՝ չափումը թերի է՝ {message}",
    );
    c.add("oc_contrib_storage_atoms", "Storage", "Պահեստ");
    c.add(
        "oc_contrib_bandwidth_atoms",
        "Bandwidth served",
        "Մատուցված թողունակություն",
    );
    c.add("oc_contrib_uptime_atoms", "Uptime", "Աշխատաժամանակ");
    c.add(
        "oc_contrib_total_atoms",
        "Total preview",
        "Ընդհանուր նախադիտում",
    );
    c.add(
        "oc_contrib_recent",
        "Accrued testnet ledger",
        "Հաշվառված testnet մատյան",
    );
    c.add(
        "oc_contrib_accrued_total",
        "Total accrued (not paid)",
        "Ընդհանուր հաշվառված (չվճարված)",
    );
    c.add(
        "oc_contrib_entries",
        "Accrued entries",
        "Հաշվառված գրառումներ",
    );
    c.add(
        "oc_contrib_empty",
        "No accrued entries yet. Accrue a measured period to record the first testnet entry.",
        "Հաշվառված գրառումներ դեռ չկան: Հաշվառիր չափված ժամանակահատված՝ առաջին testnet գրառումը գրանցելու համար:",
    );
    c.add(
        "oc_contrib_receipts_title",
        "Settlement receipts (signed, testnet)",
        "Հաշվարկի անդորրագրեր (ստորագրված, testnet)",
    );
    c.add(
        "oc_contrib_settle",
        "Issue receipt for latest accrual",
        "Թողարկել անդորրագիր վերջին հաշվառման համար",
    );
    c.add(
        "oc_contrib_settling",
        "Issuing signed receipt…",
        "Ստորագրված անդորրագիրը թողարկվում է…",
    );
    c.add(
        "oc_contrib_settle_ok",
        "Receipt issued (self-signed, not network-verified, not paid). Receipts: {count}.",
        "Անդորրագիրը թողարկված է (ինքնաստորագրված, ցանցով չստուգված, չվճարված): Անդորրագրեր՝ {count}:",
    );
    c.add(
        "oc_contrib_settle_fail",
        "Receipt refused/unavailable — nothing was issued: {message}",
        "Անդորրագիրը մերժվեց/անհասանելի է՝ ոչինչ չի թողարկվել՝ {message}",
    );
    c.add(
        "oc_contrib_receipts_count",
        "Issued receipts",
        "Թողարկված անդորրագրեր",
    );
    c.add(
        "oc_contrib_verifier_kind",
        "Verifier kind",
        "Ստուգողի տեսակը",
    );
    c.add(
        "oc_contrib_not_network_verified",
        "No — self-signed locally, not approved by the network",
        "Ոչ՝ տեղում ինքնաստորագրված, ցանցի կողմից չհաստատված",
    );
    c.add(
        "oc_contrib_receipt_latest",
        "Latest receipt",
        "Վերջին անդորրագիրը",
    );
    c.add(
        "oc_contrib_receipt_status",
        "Signature check",
        "Ստորագրության ստուգում",
    );
    c.add(
        "oc_contrib_receipt_expires",
        "Receipt expires",
        "Անդորրագիրը լրանում է",
    );
    c.add(
        "oc_contrib_receipts_empty",
        "No settlement receipts yet. Accrue a measured period, then issue its signed receipt.",
        "Հաշվարկի անդորրագրեր դեռ չկան: Հաշվառիր չափված ժամանակահատված, ապա թողարկիր դրա ստորագրված անդորրագիրը:",
    );
    c.add(
        "oc_contrib_receipts_unavailable",
        "Receipts unavailable — node not connected, so no receipts are shown: {message}",
        "Անդորրագրերն անհասանելի են՝ հանգույցը միացված չէ, ուստի անդորրագրեր չեն ցուցադրվում՝ {message}",
    );
    c.add(
        "oc_contrib_receipt_export",
        "Export receipts (JSON)",
        "Արտահանել անդորրագրերը (JSON)",
    );
    c.add(
        "oc_contrib_receipt_verify",
        "Verify latest receipt signature",
        "Ստուգել վերջին անդորրագրի ստորագրությունը",
    );
    c.add(
        "oc_contrib_receipt_verify_ok",
        "Signature valid against the receipt's own verifier key (self-consistency only; not network-verified, not paid).",
        "Ստորագրությունը վավեր է անդորրագրի սեփական ստուգողի բանալու նկատմամբ (միայն ինքնահամապատասխանություն՝ ցանցով չստուգված, չվճարված):",
    );
    c.add(
        "oc_contrib_receipt_verify_fail",
        "Receipt verification failed/unavailable: {message}",
        "Անդորրագրի ստուգումը ձախողվեց/անհասանելի է՝ {message}",
    );
    c.add(
        "oc_contrib_receipt_none",
        "No receipt to export or verify yet.",
        "Դեռ չկա արտահանելու կամ ստուգելու անդորրագիր:",
    );
    c.add(
        "oc_contrib_network_verified",
        "Yes — signed by an approved verifier (testnet, not paid)",
        "Այո՝ ստորագրված հաստատված ստուգողի կողմից (testnet, չվճարված)",
    );
    c.add(
        "oc_contrib_enrollment_title",
        "Verifier enrollment (approval)",
        "Ստուգողի գրանցում (հաստատում)",
    );
    c.add(
        "oc_contrib_approval_status",
        "This node as verifier",
        "Այս հանգույցը որպես ստուգող",
    );
    c.add(
        "oc_contrib_active_verifiers",
        "Approved verifiers",
        "Հաստատված ստուգողներ",
    );
    c.add(
        "oc_contrib_certificate_status",
        "Verifier certificate",
        "Ստուգողի վկայական",
    );
    c.add(
        "oc_contrib_certificate_expires",
        "Certificate expires (unix)",
        "Վկայականի ավարտը (unix)",
    );
    c.add(
        "oc_contrib_pending_requests",
        "Pending requests",
        "Սպասող հայտեր",
    );
    c.add(
        "oc_contrib_enroll_request",
        "Request verifier enrollment",
        "Հայտ ներկայացնել ստուգող դառնալու համար",
    );
    c.add(
        "oc_contrib_enroll_pending",
        "Enrollment request submitted — pending founder approval. Pending is not approval: receipts stay not network-verified until approved.",
        "Գրանցման հայտը ներկայացված է՝ սպասում է հիմնադրի հաստատմանը: Սպասելը հաստատում չէ՝ անդորրագրերը մնում են ցանցով չստուգված մինչև հաստատումը:",
    );
    c.add(
        "oc_contrib_enroll_fail",
        "Enrollment request refused/unavailable — nothing was submitted: {message}",
        "Գրանցման հայտը մերժվեց/անհասանելի է՝ ոչինչ չի ներկայացվել՝ {message}",
    );
    c.add(
        "oc_contrib_enrollment_unavailable",
        "Verifier enrollment unavailable — node not connected, so no approval state is shown: {message}",
        "Ստուգողի գրանցումն անհասանելի է՝ հանգույցը միացված չէ, ուստի հաստատման կարգավիճակ չի ցուցադրվում՝ {message}",
    );
    c.add(
        "oc_contrib_cosign_title",
        "Remote verifier co-signing",
        "Հեռավար ստուգողի համաստորագրում",
    );
    c.add(
        "oc_contrib_cosign_notice",
        "Ask a connected, enrolled remote verifier node to co-sign your self-signed receipt over the peer transport. Only an approved verifier's co-signature makes it network-verified; testnet accounting only — not paid, not spendable.",
        "Խնդրեք միացված, գրանցված հեռավար ստուգող հանգույցին համաստորագրել ձեր ինքնաստորագրված անդորրագիրը peer տրանսպորտով։ Միայն հաստատված ստուգողի համաստորագրությունն է այն դարձնում ցանցով ստուգված՝ միայն testnet հաշվառում, չվճարված, չծախսվող։",
    );
    c.add(
        "oc_contrib_cosign_count",
        "Co-signed receipts",
        "Համաստորագրված անդորրագրեր",
    );
    c.add(
        "oc_contrib_trust_level",
        "Trust level",
        "Վստահության մակարդակ",
    );
    c.add("oc_contrib_co_signer", "Co-signer", "Համաստորագրող");
    c.add(
        "oc_contrib_cosign_empty",
        "No co-signed receipts yet — the latest receipt is self-signed local evidence only, not network-verified.",
        "Դեռ համաստորագրված անդորրագրեր չկան՝ վերջին անդորրագիրը միայն ինքնաստորագրված տեղական ապացույց է, ցանցով չստուգված։",
    );
    c.add(
        "oc_contrib_cosign_unavailable",
        "Co-signing status unavailable — node not connected, so no co-signature state is shown: {message}",
        "Համաստորագրման կարգավիճակն անհասանելի է՝ հանգույցը միացված չէ, ուստի համաստորագրման վիճակ չի ցուցադրվում՝ {message}",
    );
    c.add(
        "oc_contrib_cosign_key_ph",
        "Remote verifier public key (64 hex)",
        "Հեռավար ստուգողի հանրային բանալի (64 hex)",
    );
    c.add(
        "oc_contrib_cosign_request",
        "Request remote co-signing",
        "Խնդրել հեռավար համաստորագրում",
    );
    c.add(
        "oc_contrib_cosign_requesting",
        "Asking the remote verifier to co-sign…",
        "Խնդրվում է հեռավար ստուգողի համաստորագրումը…",
    );
    c.add(
        "oc_contrib_cosign_key_required",
        "Enter the remote verifier node's public key (64 hex chars) first; the verifier must be a connected peer.",
        "Նախ մուտքագրեք հեռավար ստուգող հանգույցի հանրային բանալին (64 hex նիշ)՝ ստուգողը պետք է միացված peer լինի։",
    );
    c.add(
        "oc_contrib_cosign_ok",
        "Remote co-signed and network-verified by an approved verifier (testnet accounting only; not paid, not spendable).",
        "Հեռավար համաստորագրված և ցանցով ստուգված է հաստատված ստուգողի կողմից (միայն testnet հաշվառում՝ չվճարված, չծախսվող)։",
    );
    c.add(
        "oc_contrib_cosign_not_verified",
        "Co-signed, but NOT network-verified: this node's founder has not approved that verifier, so nothing was stored. {message}",
        "Համաստորագրված է, բայց ցանցով ՉԻ ստուգված՝ այս հանգույցի հիմնադիրը չի հաստատել այդ ստուգողին, ուստի ոչինչ չի պահպանվել։ {message}",
    );
    c.add(
        "oc_contrib_cosign_rejected",
        "Remote verifier refused to co-sign ({reason}): {message}",
        "Հեռավար ստուգողը մերժեց համաստորագրելը ({reason})՝ {message}",
    );
    c.add(
        "oc_contrib_cosign_fail",
        "Co-signing request failed/unavailable — receipt stays self-signed, not network-verified: {message}",
        "Համաստորագրման հայտը ձախողվեց/անհասանելի է՝ անդորրագիրը մնում է ինքնաստորագրված, ցանցով չստուգված՝ {message}",
    );
    c.add(
        "oc_contrib_cosign_export",
        "Export co-signed receipts (JSON)",
        "Արտահանել համաստորագրված անդորրագրերը (JSON)",
    );
    c.add(
        "oc_contrib_cosign_export_none",
        "No co-signed receipts to export yet — nothing was downloaded.",
        "Արտահանելու համաստորագրված անդորրագրեր դեռ չկան՝ ոչինչ չներբեռնվեց։",
    );
    c.add(
        "oc_contrib_cosign_import",
        "Import co-signed receipts (JSON)",
        "Ներմուծել համաստորագրված անդորրագրերը (JSON)",
    );
    c.add(
        "oc_contrib_cosign_importing",
        "Importing {count} co-signed receipt(s) — each is stored only if it network-verifies against an approved verifier right now…",
        "Ներմուծվում է {count} համաստորագրված անդորրագիր՝ յուրաքանչյուրը պահպանվում է միայն հենց հիմա հաստատված ստուգողի կողմից ցանցային ստուգումն անցնելու դեպքում…",
    );
    c.add(
        "oc_contrib_cosign_import_done",
        "Import finished: {imported} imported (network-verified, testnet only — not paid, not spendable), {rejected} rejected by the node.",
        "Ներմուծումն ավարտվեց՝ {imported} ներմուծվեց (ցանցով ստուգված, միայն testnet՝ չվճարված, չծախսվող), {rejected} մերժվեց հանգույցի կողմից։",
    );
    c.add(
        "oc_contrib_cosign_import_none",
        "No co-signed receipts found in that file — nothing was imported. Use an exported co-signed receipts JSON or a single co-signed receipt.",
        "Այդ ֆայլում համաստորագրված անդորրագրեր չգտնվեցին՝ ոչինչ չներմուծվեց։ Օգտագործեք արտահանված համաստորագրված անդորրագրերի JSON կամ մեկ համաստորագրված անդորրագիր։",
    );
    c.add(
        "oc_contrib_receipt_verify_network_ok",
        "Network-verified: signed by an approved verifier (testnet accounting only; not paid, not spendable).",
        "Ցանցով ստուգված է՝ ստորագրված հաստատված ստուգողի կողմից (միայն testnet հաշվառում՝ չվճարված, չծախսվող):",
    );
    c.add(
        "oc_contrib_receipt_import",
        "Import receipts (JSON)",
        "Ներմուծել անդորրագրերը (JSON)",
    );
    c.add(
        "oc_contrib_receipt_importing",
        "Importing {count} receipt(s) — each is stored only if it network-verifies against an approved verifier…",
        "Ներմուծվում է {count} անդորրագիր՝ յուրաքանչյուրը պահպանվում է միայն հաստատված ստուգողի կողմից ցանցային ստուգումն անցնելու դեպքում…",
    );
    c.add(
        "oc_contrib_receipt_import_done",
        "Import finished: {imported} imported (network-verified, testnet only — not paid, not spendable), {rejected} rejected by the node.",
        "Ներմուծումն ավարտվեց՝ {imported} ներմուծվեց (ցանցով ստուգված, միայն testnet՝ չվճարված, չծախսվող), {rejected} մերժվեց հանգույցի կողմից։",
    );
    c.add(
        "oc_contrib_receipt_import_first_error",
        "First rejection: {message}",
        "Առաջին մերժումը՝ {message}",
    );
    c.add(
        "oc_contrib_receipt_import_none",
        "No receipts found in that file — nothing was imported. Use an exported receipts JSON or a single signed receipt.",
        "Այդ ֆայլում անդորրագրեր չգտնվեցին՝ ոչինչ չներմուծվեց։ Օգտագործեք արտահանված անդորրագրերի JSON կամ մեկ ստորագրված անդորրագիր։",
    );
    c.add(
        "oc_contrib_receipt_import_bad_json",
        "That file is not valid JSON — nothing was imported.",
        "Այդ ֆայլը վավեր JSON չէ՝ ոչինչ չներմուծվեց։",
    );
    c.add(
        "oc_epoch_title",
        "Monthly coin cycle (epochs)",
        "Ամսական coin ցիկլ (epoch-ներ)",
    );
    c.add(
        "oc_epoch_notice",
        "Each epoch is one UTC calendar month. Totals are summed from real measured accrual entries (testnet, not paid, not spendable). The payout schedule is a simulation of when a payout would be scheduled — it pays nothing and promises nothing.",
        "Յուրաքանչյուր epoch-ը մեկ օրացուցային ամիս է (UTC)։ Ընդհանուրները գումարվում են իրական չափված հաշվառման գրառումներից (testnet, չվճարված, չծախսվող)։ Վճարման ժամանակացույցը սիմուլյացիա է, թե երբ կնշանակվեր վճարումը՝ այն ոչինչ չի վճարում և ոչինչ չի խոստանում։",
    );
    c.add(
        "oc_epoch_unavailable",
        "Monthly cycle unavailable — node not connected, so no epoch totals are shown: {message}",
        "Ամսական ցիկլն անհասանելի է՝ հանգույցը միացված չէ, ուստի epoch-ների ընդհանուրներ չեն ցուցադրվում՝ {message}",
    );
    c.add("oc_epoch_current", "Current epoch", "Ընթացիկ epoch");
    c.add(
        "oc_epoch_closes",
        "Epoch closes (UTC)",
        "Epoch-ը փակվում է (UTC)",
    );
    c.add("oc_epoch_status", "Epoch status", "Epoch-ի կարգավիճակ");
    c.add(
        "oc_epoch_entries",
        "Accrued entries",
        "Հաշվառված գրառումներ",
    );
    c.add(
        "oc_epoch_straddling",
        "Entries straddling month start (counted whole, not split)",
        "Ամսվա սկիզբը հատող գրառումներ (հաշվված ամբողջությամբ, չբաժանված)",
    );
    c.add(
        "oc_epoch_total",
        "Epoch total (testnet)",
        "Epoch-ի ընդհանուրը (testnet)",
    );
    c.add(
        "oc_epoch_served",
        "Measured bytes served in epoch",
        "Epoch-ում չափված մատուցված բայթեր",
    );
    c.add(
        "oc_epoch_uptime_total",
        "Measured uptime in epoch",
        "Epoch-ում չափված աշխատաժամանակ",
    );
    c.add(
        "oc_epoch_stored_max",
        "Largest confirmed stored gauge in epoch",
        "Epoch-ում հաստատված պահեստի ամենամեծ ցուցիչը",
    );
    c.add(
        "oc_epoch_schedule_title",
        "Payout schedule (simulation only)",
        "Վճարման ժամանակացույց (միայն սիմուլյացիա)",
    );
    c.add(
        "oc_epoch_simulated_payout",
        "Simulated payout moment",
        "Սիմուլացված վճարման պահը",
    );
    c.add("oc_epoch_stage", "Simulation stage", "Սիմուլյացիայի փուլը");
    c.add(
        "oc_epoch_sim_amount",
        "Would cover (testnet accrual)",
        "Կծածկեր (testnet հաշվառում)",
    );
    c.add(
        "oc_epoch_not_paid",
        "Simulation only — not paid, not spendable, no payout promised",
        "Միայն սիմուլյացիա՝ չվճարված, չծախսվող, վճարում չի խոստացվում",
    );
    c.add(
        "oc_wallet_cycle_title",
        "Wallet & monthly cycle",
        "Դրամապանակ և ամսական ցիկլ",
    );
    c.add(
        "oc_wallet_ledger_balance",
        "ONECOIN ledger balance (this node's ledger)",
        "ONECOIN մատյանի մնացորդ (այս հանգույցի մատյանը)",
    );
    c.add("oc_wallet_balance_atoms", "{count} atoms", "{count} ատոմ");
    c.add(
        "oc_wallet_testnet_accrued",
        "Testnet contribution accrual (separate, not spendable)",
        "Testnet ներդրման հաշվառում (առանձին, չծախսվող)",
    );
    c.add(
        "oc_wallet_next_simulated",
        "Next simulated payout (simulation only, not paid)",
        "Հաջորդ սիմուլացված վճարումը (միայն սիմուլյացիա, չվճարված)",
    );
    c.add(
        "oc_wallet_cycle_unavailable",
        "Wallet/monthly-cycle data unavailable — node not connected, so no balance or accrual is shown: {message}",
        "Դրամապանակի/ամսական ցիկլի տվյալներն անհասանելի են՝ հանգույցը միացված չէ, ուստի ոչ մնացորդ, ոչ հաշվառում չի ցուցադրվում՝ {message}",
    );
    c.add(
        "oc_wallet_ledger_note",
        "Ledger balance and testnet accrual are different things and are never added together here. Accrual becomes spendable only through verifier settlement, which has not happened for these amounts.",
        "Մատյանի մնացորդը և testnet հաշվառումը տարբեր բաներ են և այստեղ երբեք չեն գումարվում։ Հաշվառումը ծախսելի է դառնում միայն ստուգողի հաշվարկով, ինչը այս գումարների համար չի եղել։",
    );
    c.add(
        "oc_transfer_title",
        "Testnet coin transfers (wallet to wallet)",
        "Testnet coin փոխանցումներ (դրամապանակից դրամապանակ)",
    );
    c.add(
        "oc_transfer_notice",
        "Send accrued testnet atoms to another wallet. The sender is debited at once and gets a signed receipt; when the recipient node is a connected peer the receipt is delivered over the network and credited automatically, otherwise the recipient imports it manually. A transfer is network-verified only when an enrolled verifier attests the sender's verified accrual covers it; otherwise it stays labeled unverified. Testnet accounting only — not paid, not spendable, never minted beyond measured accrual.",
        "Ուղարկիր հաշվառված testnet ատոմներ մեկ այլ դրամապանակի։ Ուղարկողից գանձվում է անմիջապես, և նա ստանում է ստորագրված անդորրագիր. երբ ստացող հանգույցը միացված peer է, անդորրագիրը առաքվում է ցանցով և մուտքագրվում ավտոմատ, հակառակ դեպքում ստացողը ներմուծում է այն ձեռքով։ Փոխանցումը ցանցով ստուգված է միայն այն ժամանակ, երբ գրանցված ստուգողը հավաստում է, որ ուղարկողի ստուգված հաշվառումը ծածկում է այն. հակառակ դեպքում այն մնում է չստուգված նշված։ Միայն testnet հաշվառում՝ չվճարված, չծախսվող, երբեք չի թողարկվում չափված հաշվառումից ավել։",
    );
    c.add(
        "oc_transfer_loading",
        "Loading testnet wallet…",
        "Testnet դրամապանակը բեռնվում է…",
    );
    c.add(
        "oc_transfer_wallet_id",
        "Your wallet id",
        "Քո դրամապանակի id-ն",
    );
    c.add(
        "oc_transfer_accrued",
        "Accrued from measured contribution (testnet atoms)",
        "Հաշվառված չափված ներդրումից (testnet ատոմ)",
    );
    c.add(
        "oc_transfer_received",
        "Received via imported receipts (testnet atoms)",
        "Ստացված ներմուծված անդորրագրերով (testnet ատոմ)",
    );
    c.add(
        "oc_transfer_sent",
        "Sent via issued receipts (testnet atoms)",
        "Ուղարկված տրված անդորրագրերով (testnet ատոմ)",
    );
    c.add(
        "oc_transfer_available",
        "Available to send (testnet atoms, not spendable money)",
        "Ուղարկելու համար հասանելի (testnet ատոմ, ոչ ծախսվող փող)",
    );
    c.add(
        "oc_transfer_to_ph",
        "Recipient wallet id (64 hex)",
        "Ստացողի դրամապանակի id (64 hex)",
    );
    c.add(
        "oc_transfer_amount_ph",
        "Amount (testnet atoms)",
        "Գումարը (testnet ատոմ)",
    );
    c.add(
        "oc_transfer_memo_ph",
        "Memo (optional)",
        "Նշում (ըստ ցանկության)",
    );
    c.add(
        "oc_transfer_send",
        "Send testnet atoms",
        "Ուղարկել testnet ատոմներ",
    );
    c.add("oc_transfer_sending", "Sending…", "Ուղարկվում է…");
    c.add(
        "oc_transfer_required",
        "Enter a recipient wallet id (64 hex) and a positive whole amount of testnet atoms.",
        "Մուտքագրիր ստացողի դրամապանակի id (64 hex) և testnet ատոմների դրական ամբողջ գումար։",
    );
    c.add(
        "oc_transfer_sent_ok",
        "Transfer issued (testnet, not paid). Transfer: {id}",
        "Փոխանցումը տրված է (testnet, չվճարված)։ Փոխանցում՝ {id}",
    );
    c.add(
        "oc_transfer_replayed",
        "Already issued earlier with this idempotency key — no second debit. Transfer: {id}",
        "Արդեն տրված էր այս idempotency բանալիով՝ երկրորդ գանձում չկա։ Փոխանցում՝ {id}",
    );
    c.add(
        "oc_transfer_fail",
        "Transfer refused, nothing debited: {message}",
        "Փոխանցումը մերժվեց, ոչինչ չգանձվեց՝ {message}",
    );
    c.add(
        "oc_transfer_history",
        "Transfer receipts",
        "Փոխանցումների անդորրագրեր",
    );
    c.add(
        "oc_transfer_empty",
        "No testnet transfers yet.",
        "Դեռ testnet փոխանցումներ չկան։",
    );
    c.add(
        "oc_transfer_unavailable",
        "Testnet wallet unavailable — node not connected, so no balance is shown: {message}",
        "Testnet դրամապանակն անհասանելի է՝ հանգույցը միացված չէ, ուստի մնացորդ չի ցուցադրվում՝ {message}",
    );
    c.add(
        "oc_transfer_receipt_label",
        "Signed transfer receipt (give to recipient / paste one addressed to you)",
        "Ստորագրված փոխանցման անդորրագիր (տուր ստացողին / տեղադրիր քեզ հասցեագրվածը)",
    );
    c.add(
        "oc_transfer_receipt_ph",
        "Paste a signed transfer receipt JSON addressed to your wallet",
        "Տեղադրիր քո դրամապանակին հասցեագրված ստորագրված փոխանցման անդորրագրի JSON-ը",
    );
    c.add(
        "oc_transfer_import",
        "Import receipt (credit my wallet)",
        "Ներմուծել անդորրագիրը (մուտքագրել իմ դրամապանակին)",
    );
    c.add(
        "oc_transfer_import_ok",
        "Receipt imported and credited: {count} testnet atoms (testnet only, not paid, not spendable).",
        "Անդորրագիրը ներմուծվեց և մուտքագրվեց՝ {count} testnet ատոմ (միայն testnet, չվճարված, չծախսվող)։",
    );
    c.add(
        "oc_transfer_import_fail",
        "Import refused, nothing credited: {message}",
        "Ներմուծումը մերժվեց, ոչինչ չմուտքագրվեց՝ {message}",
    );
    c.add(
        "oc_transfer_verify",
        "Verify receipt only (credits nothing)",
        "Միայն ստուգել անդորրագիրը (ոչինչ չի մուտքագրում)",
    );
    c.add(
        "oc_transfer_verify_valid",
        "Receipt signature is valid: the named sender signed these testnet terms. This is not paid, not spendable, and credits nothing.",
        "Անդորրագրի ստորագրությունը վավեր է. նշված ուղարկողը ստորագրել է այս testnet պայմանները։ Սա չվճարված է, չծախսվող և ոչինչ չի մուտքագրում։",
    );
    c.add(
        "oc_transfer_verify_invalid",
        "Receipt is NOT valid: {message}. Nothing was credited.",
        "Անդորրագիրը վավեր ՉԷ՝ {message}։ Ոչինչ չմուտքագրվեց։",
    );
    c.add(
        "oc_transfer_verify_fail",
        "Verification could not run: {message}",
        "Ստուգումը չհաջողվեց կատարել՝ {message}",
    );
    c.add(
        "oc_transfer_verify_unavailable",
        "Verification result unavailable: the node reply had no verdict.",
        "Ստուգման արդյունքը հասանելի չէ. հանգույցի պատասխանը վճիռ չուներ։",
    );
    c.add("oc_transfer_verify_id", "Transfer id", "Փոխանցման id");
    c.add(
        "oc_transfer_verify_from",
        "From wallet",
        "Ուղարկող դրամապանակ",
    );
    c.add("oc_transfer_verify_to", "To wallet", "Ստացող դրամապանակ");
    c.add(
        "oc_transfer_verify_amount",
        "Amount (testnet atoms)",
        "Գումար (testnet ատոմ)",
    );
    c.add(
        "oc_transfer_delivery_credited",
        "Delivered over the network: the recipient node validated and credited it (signed ack received).",
        "Առաքվել է ցանցով. ստացող հանգույցը ստուգել և մուտքագրել է այն (ստորագրված հաստատում ստացվել է)։",
    );
    c.add(
        "oc_transfer_delivery_already",
        "Delivered over the network: the recipient had already imported it, so nothing was credited twice.",
        "Առաքվել է ցանցով. ստացողն արդեն ներմուծել էր այն, այնպես որ ոչինչ երկու անգամ չմուտքագրվեց։",
    );
    c.add(
        "oc_transfer_delivery_not_connected",
        "Recipient peer is not connected, so network delivery did not happen; deliver later or give the signed receipt below to the recipient wallet to import.",
        "Ստացող peer-ը միացված չէ, այնպես որ ցանցային առաքում չկատարվեց. առաքիր ավելի ուշ կամ ներքևի ստորագրված անդորրագիրը տուր ստացողի դրամապանակին ներմուծելու համար։",
    );
    c.add(
        "oc_transfer_delivery_failed",
        "Network delivery was not confirmed by the recipient; the transfer stands, but do not assume the recipient credited it.",
        "Ցանցային առաքումը ստացողի կողմից չհաստատվեց. փոխանցումը ուժի մեջ է, բայց մի ենթադրիր, որ ստացողը մուտքագրել է այն։",
    );
    c.add(
        "oc_transfer_trust_attested",
        "network-verified (enrolled verifier attested sender accrual)",
        "ցանցով ստուգված (գրանցված ստուգողը հավաստել է ուղարկողի հաշվառումը)",
    );
    c.add(
        "oc_transfer_trust_unverified",
        "unverified (sender signature only, accrual not network-checked)",
        "չստուգված (միայն ուղարկողի ստորագրությունը, հաշվառումը ցանցով չի ստուգվել)",
    );
    c.add(
        "oc_transfer_received_verified",
        "Received network-verified (testnet atoms)",
        "Ստացված ցանցով ստուգված (testnet ատոմ)",
    );
    c.add(
        "oc_transfer_received_unverified",
        "Received unverified (testnet atoms)",
        "Ստացված չստուգված (testnet ատոմ)",
    );
    c.add(
        "oc_transfer_verifier_ph",
        "Verifier public key (64 hex) for sender-honesty check",
        "Ստուգողի հանրային բանալին (64 hex) ուղարկողի ազնվության ստուգման համար",
    );
    c.add(
        "oc_transfer_attest",
        "Request verifier check (receipt above)",
        "Խնդրել ստուգողի ստուգում (վերևի անդորրագիրը)",
    );
    c.add(
        "oc_transfer_attesting",
        "Asking the verifier peer to check sender honesty…",
        "Ստուգող peer-ին խնդրում ենք ստուգել ուղարկողի ազնվությունը…",
    );
    c.add(
        "oc_transfer_attest_required",
        "Paste your sent receipt above and enter the verifier public key (64 hex).",
        "Տեղադրիր վերևում քո ուղարկած անդորրագիրը և մուտքագրիր ստուգողի հանրային բանալին (64 hex)։",
    );
    c.add(
        "oc_transfer_attest_ok",
        "Verifier attested sender honesty and it network-verifies here: this transfer is network-verified (testnet only, not paid, not spendable). Deliver it again so the recipient stores the attestation.",
        "Ստուգողը հավաստել է ուղարկողի ազնվությունը, և այն այստեղ ցանցով ստուգվում է. այս փոխանցումը ցանցով ստուգված է (միայն testnet, չվճարված, չծախսվող)։ Առաքիր այն կրկին, որպեսզի ստացողը պահի հավաստումը։",
    );
    c.add(
        "oc_transfer_attest_not_verified",
        "Attested, but not network-verified by this node's registry, so it was not stored: {message}",
        "Հավաստվել է, բայց այս հանգույցի ռեեստրով ցանցով չի ստուգվում, այնպես որ չպահվեց՝ {message}",
    );
    c.add(
        "oc_transfer_attest_fail",
        "Verifier check refused or unavailable; the transfer stays unverified: {message}",
        "Ստուգողի ստուգումը մերժվեց կամ անհասանելի է. փոխանցումը մնում է չստուգված՝ {message}",
    );
    c.add(
        "oc_transfer_deliver",
        "Deliver to recipient peer (receipt above)",
        "Առաքել ստացող peer-ին (վերևի անդորրագիրը)",
    );
    c.add(
        "oc_transfer_deliver_ok",
        "Delivery result: {status}.",
        "Առաքման արդյունքը՝ {status}։",
    );
    c.add(
        "oc_transfer_deliver_fail",
        "Delivery not confirmed: {message}",
        "Առաքումը չհաստատվեց՝ {message}",
    );
    c.add("oc_transfer_direction_sent", "sent", "ուղարկված");
    c.add("oc_transfer_direction_received", "received", "ստացված");
    c.add(
        "oc_tiers_title",
        "Contribution hierarchy",
        "Ներդրման հիերարխիա",
    );
    c.add("tier_free_brief", "0 contribution", "0 ներդրում");
    c.add(
        "tier_free_res",
        "20 GB · 1 CPU · 1 GB RAM VPS",
        "20 GB · 1 CPU · 1 GB RAM VPS",
    );
    c.add(
        "tier_free_reward",
        "No contribution reward",
        "Ներդրման պարգև չկա",
    );
    c.add(
        "tier_basic_brief",
        "Any verified resource",
        "Ցանկացած ստուգված ռեսուրս",
    );
    c.add(
        "tier_basic_res",
        "Your resource + 20 GB · 2 CPU · 4 GB RAM · 24/7",
        "Քո ռեսուրսը + 20 GB · 2 CPU · 4 GB RAM · 24/7",
    );
    c.add(
        "tier_basic_reward",
        "10 ONECOIN/month minimum",
        "նվազագույնը 10 ONECOIN/ամիս",
    );
    c.add(
        "tier_netplus_brief",
        "100 GB · 4 CPU · 8 GB RAM · 1 TB+",
        "100 GB · 4 CPU · 8 GB RAM · 1 TB+",
    );
    c.add(
        "tier_netplus_res",
        "Your resource + 30 GB · 2 CPU · 8 GB RAM · 24/7",
        "Քո ռեսուրսը + 30 GB · 2 CPU · 8 GB RAM · 24/7",
    );
    c.add(
        "tier_netplus_reward",
        "40–50 ONECOIN/month minimum",
        "նվազագույնը 40–50 ONECOIN/ամիս",
    );
    c.add(
        "tier_netpro_brief",
        "1 TB+ · 8 CPU · GPU · 16 GB+ RAM",
        "1 TB+ · 8 CPU · GPU · 16 GB+ RAM",
    );
    c.add(
        "tier_netpro_res",
        "Your resource + NET-equivalent resource",
        "Քո ռեսուրսը + NET-համարժեք ռեսուրս",
    );
    c.add(
        "tier_netpro_reward",
        "Usage-based reward",
        "Օգտագործման վրա հիմնված պարգև",
    );
    c.add(
        "tier_netultra_brief",
        "Multiple nodes/servers",
        "Բազմաթիվ հանգույցներ/սերվերներ",
    );
    c.add(
        "tier_netultra_res",
        "Data-centre capabilities",
        "Տվյալների կենտրոնի հնարավորություններ",
    );
    c.add(
        "tier_netultra_reward",
        "Usage + contribution",
        "Օգտագործում + ներդրում",
    );
    c.add("tier_pro_brief", "100+ servers", "100+ սերվեր");
    c.add(
        "tier_pro_res",
        "Large infrastructure governance",
        "Խոշոր ենթակառուցվածքի կառավարում",
    );
    c.add(
        "tier_pro_reward",
        "Usage + contribution",
        "Օգտագործում + ներդրում",
    );
    c.add(
        "tier_datagroup_brief",
        "100,000+ resource units",
        "100,000+ ռեսուրսային միավոր",
    );
    c.add(
        "tier_datagroup_res",
        "Full Data Group management",
        "Ամբողջական Data Group կառավարում",
    );
    c.add(
        "tier_datagroup_reward",
        "Usage + contribution",
        "Օգտագործում + ներդրում",
    );
    c.add(
        "tier_centregroup_brief",
        "1,000,000+ resource units",
        "1,000,000+ ռեսուրսային միավոր",
    );
    c.add(
        "tier_centregroup_res",
        "Full Centre Group management",
        "Ամբողջական Centre Group կառավարում",
    );
    c.add(
        "tier_centregroup_reward",
        "Usage + contribution",
        "Օգտագործում + ներդրում",
    );
    c.add(
        "tier_awenetuser_brief",
        "Network governance",
        "Ցանցի կառավարում",
    );
    c.add(
        "tier_awenetuser_res",
        "Protocol governance; no infinite balance/resources",
        "Պրոտոկոլի կառավարում, անսահմանափակ մնացորդ/ռեսուրս չկա",
    );
    c.add(
        "tier_awenetuser_reward",
        "Governance-controlled issuance",
        "Կառավարման վերահսկվող թողարկում",
    );
    c.add(
        "oc_aweid_unavailable",
        "AWE ID unavailable",
        "AWE ID-ն անհասանելի է",
    );
    c.add(
        "oc_score",
        "Resource score · {score}",
        "Ռեսուրսի միավոր · {score}",
    );
    c.add(
        "oc_contribution_unavailable",
        "Contribution unavailable",
        "Ներդրումն անհասանելի է",
    );
    c.add("oc_ledger_offline", "Ledger offline", "Գիրքն անցանց է");
    c.add(
        "oc_start_node",
        "Start an ONEBANK-enabled node",
        "Գործարկիր ONEBANK-ով հանգույց",
    );
    c.add("oc_price_unavailable", "unavailable", "անհասանելի է");
    c.add("oc_receive_title", "Receive ONECOIN", "ONECOIN ստանալ");
    c.add(
        "oc_receive_hint",
        "Share this AWE ID to receive ONECOIN transfers. The sender can read it with Scan to pay.",
        "Կիսվիր այս AWE ID-ով ONECOIN փոխանցումներ ստանալու համար: Ուղարկողը կարող է այն կարդալ Scan to pay-ով:",
    );
    c.add("oc_close", "Close", "Փակել");
    c.add(
        "oc_wallet_unavailable",
        "Wallet unavailable: start the node backend to show your receive QR.",
        "Դրամապանակն անհասանելի է՝ գործարկիր հանգույցի backend-ը՝ QR-ը տեսնելու համար:",
    );
    c.add(
        "oc_scan_title",
        "Scan recipient QR",
        "Սկանավորել ստացողի QR-ը",
    );
    c.add(
        "oc_scan_hint",
        "Point the camera at an AWE ID QR code. Scanning stops automatically after 30 seconds.",
        "Ուղղիր տեսախցիկը AWE ID QR կոդի վրա: Սկանավորումն ավտոմատ կանգնում է 30 վայրկյանից:",
    );
    c.add("oc_cancel", "Cancel", "Չեղարկել");
    c.add(
        "oc_scan_unsupported",
        "Camera QR scanning needs a browser with BarcodeDetector and camera access; paste the recipient AWE ID instead.",
        "Տեսախցիկով QR սկանավորումը պահանջում է BarcodeDetector-ով բրաուզեր և տեսախցիկի հասանելիություն, փոխարենը կպցրուր ստացողի AWE ID-ն:",
    );
    c.add(
        "oc_scan_filled",
        "Recipient filled from QR. Review the amount and send.",
        "Ստացողը լրացված է QR-ից: Ստուգիր գումարը և ուղարկիր:",
    );
    c.add(
        "oc_scan_timeout",
        "No AWE ID QR found in 30 seconds; paste the recipient AWE ID instead.",
        "30 վայրկյանում AWE ID QR չգտնվեց, փոխարենը կպցրուր ստացողի AWE ID-ն:",
    );
    c.add(
        "oc_scan_fail",
        "Camera scanning failed: {message}; paste the recipient AWE ID instead.",
        "Տեսախցիկով սկանավորումը ձախողվեց՝ {message}, փոխարենը կպցրուր ստացողի AWE ID-ն:",
    );
    c.add("oc_local_draft", "local draft", "տեղային սևագիր");
    c.add(
        "oc_no_offers",
        "No local offers. Connected ONEBANK offers appear here.",
        "Տեղային առաջարկներ չկան: Միացված ONEBANK-ի առաջարկները հայտնվում են այստեղ:",
    );
    c
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn translates_both_locales() {
        let c = product_catalog();
        assert_eq!(c.get(Locale::En, "nav_home"), "Home");
        assert_eq!(c.get(Locale::Hy, "nav_home"), "Գլխավոր");
        assert!(c.key_count() >= 20);
    }

    #[test]
    fn falls_back_to_english_and_key() {
        let mut c = Catalog::new();
        c.add("only_en", "English only", "");
        assert_eq!(c.get(Locale::Hy, "only_en"), "English only");
        assert_eq!(c.get(Locale::En, "missing"), "missing");
    }

    #[test]
    fn formats_placeholders() {
        let c = product_catalog();
        let mut args = BTreeMap::new();
        args.insert("score", "87".to_string());
        let en = c.format(Locale::En, "health_score", &args);
        assert_eq!(en, "Health score: 87");
        let hy = c.format(Locale::Hy, "health_score", &args);
        assert_eq!(hy, "Առողջության միավոր՝ 87");
        assert_eq!(c.format(Locale::En, "missing", &args), "missing");
    }

    #[test]
    fn serializes_to_json() {
        let c = product_catalog();
        let json = serde_json::to_string(&c).unwrap();
        let back: Catalog = serde_json::from_str(&json).unwrap();
        assert_eq!(back.key_count(), c.key_count());
    }

    #[test]
    fn parses_locale_codes() {
        assert_eq!(Locale::from_code("en"), Some(Locale::En));
        assert_eq!(Locale::from_code(" hy "), Some(Locale::Hy));
        assert_eq!(Locale::from_code("fr"), None);
        assert_eq!(Locale::from_code(""), None);
    }

    #[test]
    fn economy_keys_exist_in_both_locales() {
        let c = product_catalog();
        for key in [
            "lang_toggle",
            "status_published",
            "cat_engineering",
            "cx_expert",
            "kind_digital",
            "awk_hero_title",
            "mkt_confirm",
            "fnd_publish_btn",
            "oc_send",
            "tier_basic_reward",
        ] {
            assert_ne!(
                c.get(Locale::En, key),
                key,
                "missing English text for economy key {key}"
            );
            assert_ne!(
                c.get(Locale::Hy, key),
                key,
                "missing Armenian text for economy key {key}"
            );
        }
        assert!(c.key_count() >= 250);
    }

    #[test]
    fn every_catalog_entry_has_english_and_armenian_text() {
        let c = product_catalog();
        let en = c.messages(Locale::En);
        let hy = c.messages(Locale::Hy);
        assert_eq!(en.len(), c.key_count());
        assert_eq!(hy.len(), c.key_count());
        assert!(en.values().all(|text| !text.is_empty()));
        assert!(hy.values().all(|text| !text.is_empty()));
        assert_eq!(en.get("nav_home").map(String::as_str), Some("Home"));
        assert_eq!(hy.get("nav_home").map(String::as_str), Some("Գլխավոր"));
    }

    #[test]
    fn messages_map_omits_unknown_keys() {
        let c = product_catalog();
        let en = c.messages(Locale::En);
        assert!(!en.contains_key("definitely_not_a_key"));
        assert!(en.contains_key("awk_hero_sub"));
    }
}
