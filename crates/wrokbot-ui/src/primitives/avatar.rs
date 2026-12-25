//! Deterministic same-origin avatar or initials fallback.

use leptos::prelude::*;
use sha2::{Digest, Sha256};

/// Avatar diameter from the first-source 24/32/40px set.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AvatarSize {
    /// 24px compact roster avatar.
    Small,
    /// 32px default avatar.
    #[default]
    Medium,
    /// 40px profile/transcript avatar.
    Large,
}

impl AvatarSize {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Small => "sm",
            Self::Medium => "md",
            Self::Large => "lg",
        }
    }
}

/// Stable principal avatar. Remote image URLs are constructively rejected.
#[component]
pub fn Avatar(
    #[prop(into)] principal_id: String,
    #[prop(into)] name: TextProp,
    #[prop(optional, into)] image_src: Option<String>,
    #[prop(optional)] size: AvatarSize,
) -> impl IntoView {
    assert!(!name.get().is_empty(), "Avatar name must be nonempty");
    assert!(
        !principal_id.is_empty()
            && principal_id.len() <= 256
            && !principal_id.as_bytes().contains(&0),
        "Avatar principal_id must be bounded and nonempty"
    );
    if let Some(source) = &image_src {
        assert_same_origin_image(source);
    }
    let palette = palette_index(&principal_id).to_string();
    let fallback_name = name.clone();
    let image = image_src
        .map(|source| view! { <img class="ob-avatar-image" src=source alt="" /> }.into_any());
    view! {
        <span
            class="ob-avatar"
            role="img"
            aria-label=move || name.get()
            data-size=size.as_str()
            data-palette=palette
        >
            {image.unwrap_or_else(|| view! {
                <span class="ob-avatar-initials" aria-hidden="true">
                    {move || initials(&fallback_name.get())}
                </span>
            }.into_any())}
        </span>
    }
    .into_any()
}

const GENERAL_MASCOTS: [(&str, &str); 4] = [
    ("general-mist", "/brand/bots/general-mist.svg"),
    ("general-cream", "/brand/bots/general-cream.svg"),
    ("general-mint", "/brand/bots/general-mint.svg"),
    ("general-silver", "/brand/bots/general-silver.svg"),
];

/// Complete closed set of 16 built-in Wrok Bot mascot avatars.
pub(crate) const BOT_MASCOTS: [(&str, &str); 16] = [
    ("general-mist", "/brand/bots/general-mist.svg"),
    ("general-cream", "/brand/bots/general-cream.svg"),
    ("general-mint", "/brand/bots/general-mint.svg"),
    ("general-silver", "/brand/bots/general-silver.svg"),
    ("office-tasks", "/brand/bots/office-tasks.svg"),
    ("office-research", "/brand/bots/office-research.svg"),
    ("office-writing", "/brand/bots/office-writing.svg"),
    ("office-notes", "/brand/bots/office-notes.svg"),
    ("dev-code", "/brand/bots/dev-code.svg"),
    ("dev-review", "/brand/bots/dev-review.svg"),
    ("dev-data", "/brand/bots/dev-data.svg"),
    ("dev-computer", "/brand/bots/dev-computer.svg"),
    ("biz-finance", "/brand/bots/biz-finance.svg"),
    ("biz-legal", "/brand/bots/biz-legal.svg"),
    ("biz-growth", "/brand/bots/biz-growth.svg"),
    ("biz-guard", "/brand/bots/biz-guard.svg"),
];

/// Resolve one built-in same-origin Bot mascot SVG from `avatar_seed` and an optional name hint.
///
/// Tier 1 honors explicit `mascot:<slug>` or `<slug>` seeds directly; Tier 2 matches role keywords
/// across seed + display name, groups generic assistant seeds across the 4 general mascots, and
/// deterministically hashes any remaining seed across all 16 mascots.
pub(crate) fn bot_mascot_src(avatar_seed: &str, name_hint: Option<&str>) -> &'static str {
    let normalized_seed = avatar_seed.trim().to_ascii_lowercase();
    let explicit = normalized_seed
        .strip_prefix("mascot:")
        .unwrap_or(&normalized_seed);
    if let Some((_, src)) = BOT_MASCOTS.iter().find(|(slug, _)| *slug == explicit) {
        return src;
    }

    let combined = match name_hint {
        Some(name) if !name.trim().is_empty() => {
            format!("{} {}", normalized_seed, name.trim().to_lowercase())
        }
        _ => avatar_seed.trim().to_lowercase(),
    };
    let contains_any = |needles: &[&str]| needles.iter().any(|needle| combined.contains(needle));

    if contains_any(&[
        "meal", "cook", "做饭", "菜单", "食谱", "献立", "料理", "식단", "요리",
    ]) {
        return "/brand/bots/general-cream.svg";
    }
    if contains_any(&["trip", "travel", "出行", "行程", "旅行", "旅程", "여행"]) {
        return "/brand/bots/general-mint.svg";
    }
    if contains_any(&[
        "follow-up",
        "partnership",
        "customer",
        "growth",
        "market",
        "ops",
        "content planning",
        "选题",
        "客户",
        "合作",
        "跟进",
        "增长",
        "运营",
        "コンテンツ企画",
        "顧客",
        "協業",
        "フォローアップ",
        "グロース",
        "콘텐츠 기획",
        "고객",
        "협업",
        "후속",
        "성장",
        "운영",
    ]) {
        return "/brand/bots/biz-growth.svg";
    }
    if contains_any(&[
        "research",
        "analyst",
        "source comparison",
        "研究",
        "分析",
        "对照",
        "リサーチ",
        "比較",
        "리서치",
        "비교",
        "분석",
    ]) {
        return "/brand/bots/office-research.svg";
    }
    if contains_any(&["observation", "观察", "観察", "관찰"]) {
        return "/brand/bots/dev-data.svg";
    }
    if contains_any(&[
        "code change",
        "code review",
        "变更审阅",
        "审阅",
        "审查",
        "コード変更レビュー",
        "コードレビュー",
        "코드 변경 리뷰",
        "코드 리뷰",
    ]) {
        return "/brand/bots/dev-review.svg";
    }
    if contains_any(&[
        "weekly work",
        "weekly review",
        "工作回顾",
        "周报",
        "週次",
        "振り返り",
        "주간 업무",
        "회고",
    ]) {
        return "/brand/bots/office-tasks.svg";
    }
    if contains_any(&["review", "レビュー", "리뷰"]) {
        return "/brand/bots/dev-review.svg";
    }
    if contains_any(&[
        "issue",
        "repro",
        "code",
        "dev",
        "eng",
        "复现",
        "代码",
        "研发",
        "不具合",
        "再現",
        "コード",
        "開発",
        "이슈",
        "재현",
        "코드",
        "개발",
    ]) {
        return "/brand/bots/dev-code.svg";
    }
    if contains_any(&[
        "data",
        "sql",
        "metric",
        "数据",
        "データ",
        "指標",
        "데이터",
        "지표",
    ]) {
        return "/brand/bots/dev-data.svg";
    }
    if contains_any(&[
        "computer",
        "browser",
        "screen",
        "电脑",
        "浏览器",
        "コンピュータ",
        "ブラウザ",
        "컴퓨터",
        "브라우저",
    ]) {
        return "/brand/bots/dev-computer.svg";
    }
    if contains_any(&[
        "article",
        "edit",
        "writ",
        "copy",
        "文章",
        "编辑",
        "写作",
        "文案",
        "記事",
        "編集",
        "執筆",
        "편집",
        "글쓰기",
        "작성",
    ]) {
        return "/brand/bots/office-writing.svg";
    }
    if contains_any(&[
        "note",
        "meet",
        "brief",
        "纪要",
        "会议",
        "笔记",
        "会議",
        "議事録",
        "メモ",
        "회의",
        "회의록",
        "메모",
    ]) {
        return "/brand/bots/office-notes.svg";
    }
    if contains_any(&[
        "task",
        "plan",
        "action list",
        "行动清单",
        "待办",
        "计划",
        "排期",
        "タスク",
        "予定",
        "作業",
        "일정",
        "계획",
    ]) {
        return "/brand/bots/office-tasks.svg";
    }
    if contains_any(&[
        "financ", "budget", "财务", "预算", "財務", "予算", "재무", "예산",
    ]) {
        return "/brand/bots/biz-finance.svg";
    }
    if contains_any(&[
        "legal",
        "compliance",
        "法务",
        "合规",
        "法務",
        "コンプライアンス",
        "법무",
        "컴플라이언스",
    ]) {
        return "/brand/bots/biz-legal.svg";
    }
    if contains_any(&[
        "guard",
        "sec",
        "boundar",
        "安全",
        "守卫",
        "セキュリティ",
        "境界",
        "보안",
        "경계",
    ]) {
        return "/brand/bots/biz-guard.svg";
    }

    let hash = stable_hash_prefix(avatar_seed);
    if contains_any(&[
        "assistant",
        "bot",
        "helper",
        "wrok",
        "助手",
        "アシスタント",
        "어시스턴트",
    ]) {
        return GENERAL_MASCOTS[(hash as usize) % GENERAL_MASCOTS.len()].1;
    }
    BOT_MASCOTS[(hash as usize) % BOT_MASCOTS.len()].1
}

fn stable_hash_prefix(value: &str) -> u32 {
    let digest = Sha256::digest(value.as_bytes());
    u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]])
}

fn palette_index(principal_id: &str) -> u8 {
    let prefix = stable_hash_prefix(principal_id);
    u8::try_from(prefix % 8).expect("modulo eight fits u8")
}

fn initials(name: &str) -> String {
    let trimmed = name.trim();
    let Some(first) = trimmed.chars().next() else {
        return "?".to_owned();
    };
    if is_cjk(first) {
        return first.to_string();
    }
    let words = trimmed.split_whitespace().collect::<Vec<_>>();
    let mut output = String::new();
    if let Some(character) = words.first().and_then(|word| word.chars().next()) {
        output.extend(character.to_uppercase());
    }
    if words.len() > 1
        && let Some(character) = words.last().and_then(|word| word.chars().next())
    {
        output.extend(character.to_uppercase());
    }
    if output.is_empty() {
        "?".to_owned()
    } else {
        output
    }
}

fn is_cjk(character: char) -> bool {
    matches!(
        character as u32,
        0x3040..=0x30FF
            | 0x3400..=0x4DBF
            | 0x4E00..=0x9FFF
            | 0xAC00..=0xD7AF
            | 0xF900..=0xFAFF
            | 0x20000..=0x2FA1F
    )
}

fn assert_same_origin_image(source: &str) {
    assert!(
        source.starts_with('/')
            && !source.starts_with("//")
            && source.len() <= 2048
            && !source
                .bytes()
                .any(|byte| byte.is_ascii_control() || byte == b'\\'),
        "Avatar image must be one bounded same-origin absolute path"
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initials_palette_and_image_boundary_are_deterministic() {
        assert_eq!(initials("Ada Lovelace"), "AL");
        assert_eq!(initials("  张 三  "), "张");
        assert_eq!(initials("OpenMyBot"), "O");
        assert_eq!(palette_index("principal-1"), palette_index("principal-1"));
        assert!(palette_index("principal-1") < 8);
        assert_same_origin_image("/attachments/avatar.png");
    }

    #[test]
    #[should_panic(expected = "same-origin")]
    fn remote_avatar_images_are_rejected() {
        assert_same_origin_image("https://attacker.example/avatar.png");
    }

    #[test]
    fn bot_mascot_resolution_supports_explicit_slugs_role_stems_and_stable_fallbacks() {
        for (slug, expected) in BOT_MASCOTS {
            assert_same_origin_image(expected);
            assert_eq!(bot_mascot_src(slug, None), expected);
            assert_eq!(bot_mascot_src(&format!("mascot:{slug}"), None), expected);
            assert_eq!(
                bot_mascot_src(&format!("  MASCOT:{slug}  "), Some("Other")),
                expected
            );
        }

        for (seed, name, expected) in [
            (
                "research-analyst",
                Some("Research Analyst"),
                "/brand/bots/office-research.svg",
            ),
            ("a1", Some("任务计划管家"), "/brand/bots/office-tasks.svg"),
            ("a2", Some("文案写作搭档"), "/brand/bots/office-writing.svg"),
            (
                "meeting-notes",
                Some("Briefing"),
                "/brand/bots/office-notes.svg",
            ),
            ("a3", Some("Code Review 审查"), "/brand/bots/dev-review.svg"),
            ("eng-1", Some("研发助手"), "/brand/bots/dev-code.svg"),
            ("sql-bot", Some("数据指标"), "/brand/bots/dev-data.svg"),
            (
                "browser-1",
                Some("电脑操作"),
                "/brand/bots/dev-computer.svg",
            ),
            ("a4", Some("财务预算"), "/brand/bots/biz-finance.svg"),
            ("a5", Some("法务合规"), "/brand/bots/biz-legal.svg"),
            ("a6", Some("运营增长"), "/brand/bots/biz-growth.svg"),
            ("a7", Some("安全守卫"), "/brand/bots/biz-guard.svg"),
            (
                "agent_0193a1",
                Some("会议行动清单"),
                "/brand/bots/office-notes.svg",
            ),
            (
                "agent_0193a1",
                Some("Meeting action list"),
                "/brand/bots/office-notes.svg",
            ),
            (
                "agent_0193a1",
                Some("资料对照研究"),
                "/brand/bots/office-research.svg",
            ),
            (
                "agent_0193a1",
                Some("Source comparison"),
                "/brand/bots/office-research.svg",
            ),
            (
                "agent_0193a1",
                Some("代码变更审阅"),
                "/brand/bots/dev-review.svg",
            ),
            (
                "agent_0193a1",
                Some("Code change review"),
                "/brand/bots/dev-review.svg",
            ),
            (
                "agent_0193a1",
                Some("文章编辑搭档"),
                "/brand/bots/office-writing.svg",
            ),
            (
                "agent_0193a1",
                Some("Article editing teammate"),
                "/brand/bots/office-writing.svg",
            ),
            (
                "agent_0193a1",
                Some("一周工作回顾"),
                "/brand/bots/office-tasks.svg",
            ),
            (
                "agent_0193a1",
                Some("Weekly work review"),
                "/brand/bots/office-tasks.svg",
            ),
            (
                "agent_0193a1",
                Some("问题复现整理"),
                "/brand/bots/dev-code.svg",
            ),
            (
                "agent_0193a1",
                Some("Issue report organizer"),
                "/brand/bots/dev-code.svg",
            ),
            (
                "agent_0193a1",
                Some("产品观察笔记"),
                "/brand/bots/dev-data.svg",
            ),
            (
                "agent_0193a1",
                Some("Product observation notes"),
                "/brand/bots/dev-data.svg",
            ),
            (
                "agent_0193a1",
                Some("内容选题排期"),
                "/brand/bots/biz-growth.svg",
            ),
            (
                "agent_0193a1",
                Some("Content planning partner"),
                "/brand/bots/biz-growth.svg",
            ),
            (
                "agent_0193a1",
                Some("客户会议准备"),
                "/brand/bots/biz-growth.svg",
            ),
            (
                "agent_0193a1",
                Some("Customer meeting preparation"),
                "/brand/bots/biz-growth.svg",
            ),
            (
                "agent_0193a1",
                Some("合作跟进草稿"),
                "/brand/bots/biz-growth.svg",
            ),
            (
                "agent_0193a1",
                Some("Partnership follow-up draft"),
                "/brand/bots/biz-growth.svg",
            ),
            (
                "agent_0193a1",
                Some("一周做饭安排"),
                "/brand/bots/general-cream.svg",
            ),
            (
                "agent_0193a1",
                Some("Weekly meal organizer"),
                "/brand/bots/general-cream.svg",
            ),
            (
                "agent_0193a1",
                Some("出行资料整理"),
                "/brand/bots/general-mint.svg",
            ),
            (
                "agent_0193a1",
                Some("Travel information organizer"),
                "/brand/bots/general-mint.svg",
            ),
        ] {
            assert_eq!(bot_mascot_src(seed, name), expected);
        }

        let general = bot_mascot_src("wrok-assistant", Some("Wrok Assistant"));
        assert!(GENERAL_MASCOTS.iter().any(|(_, src)| *src == general));
        assert_eq!(
            general,
            bot_mascot_src("wrok-assistant", Some("Wrok Assistant"))
        );

        let fallback = bot_mascot_src("custom-seed-xyz", Some("Nova"));
        assert!(BOT_MASCOTS.iter().any(|(_, src)| *src == fallback));
        assert_eq!(fallback, bot_mascot_src("custom-seed-xyz", Some("Nova")));
    }
}
