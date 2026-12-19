//! Built-in official Wrok Bot role templates for pre-filling the new-Bot form.
//!
//! Each entry carries plain-text prompt instructions within `AgentMutationRequest` byte limits
//! and never attaches accounts or external tool permissions automatically.

use crate::i18n::Locale;

/// Official template-center URL for Simplified Chinese.
pub(crate) const TEMPLATE_CENTER_ZH: &str = "https://wrokbot.com/templates";
/// Official template-center URL for English.
pub(crate) const TEMPLATE_CENTER_EN: &str = "https://wrokbot.com/en/templates/";
/// Number of high-frequency templates shown before expanding the full catalog.
pub(crate) const FEATURED_TEMPLATE_COUNT: usize = 4;

/// Static bilingual starter definition for a managed Wrok Bot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BotTemplate {
    pub(crate) slug: &'static str,
    pub(crate) zh_name: &'static str,
    pub(crate) zh_title: &'static str,
    pub(crate) zh_role: &'static str,
    pub(crate) en_name: &'static str,
    pub(crate) en_title: &'static str,
    pub(crate) en_role: &'static str,
}

impl BotTemplate {
    pub(crate) const fn name(&self, locale: Locale) -> &'static str {
        match locale {
            Locale::zh_CN => self.zh_name,
            Locale::en => self.en_name,
        }
    }

    pub(crate) const fn title(&self, locale: Locale) -> &'static str {
        match locale {
            Locale::zh_CN => self.zh_title,
            Locale::en => self.en_title,
        }
    }

    pub(crate) const fn role(&self, locale: Locale) -> &'static str {
        match locale {
            Locale::zh_CN => self.zh_role,
            Locale::en => self.en_role,
        }
    }
}

/// Official template-center link matching the active UI locale.
pub(crate) const fn template_center_url(locale: Locale) -> &'static str {
    match locale {
        Locale::zh_CN => TEMPLATE_CENTER_ZH,
        Locale::en => TEMPLATE_CENTER_EN,
    }
}

/// Twelve official starter templates; the first four are featured by default.
pub(crate) const OFFICIAL_BOT_TEMPLATES: [BotTemplate; 12] = [
    BotTemplate {
        slug: "meeting-actions",
        zh_name: "会议行动清单",
        zh_title: "把零散会议记录整理成决定、分工和待确认事项。",
        zh_role: "请根据我提供的会议记录，整理讨论结论、明确决定、行动事项和待确认问题。行动表列出任务、负责人、期限及原文依据；原文没有的信息标为待确认。区分提议与已决定事项，不替任何人作承诺。先给一页摘要，再给行动表，不发送消息或创建日程。",
        en_name: "Meeting action list",
        en_title: "Turn scattered meeting notes into decisions, responsibilities and open questions.",
        en_role: "Use my meeting notes to organize conclusions, explicit decisions, action items and open questions. For each action, include the task, owner, deadline and supporting passage. Mark missing information as needing confirmation. Distinguish proposals from decisions and make no commitments for anyone. Start with a one-page summary, then the action table. Do not send messages or create calendar events.",
    },
    BotTemplate {
        slug: "source-comparison",
        zh_name: "资料对照研究",
        zh_title: "把几份资料放在一起，找出共识、差异和证据缺口。",
        zh_role: "请围绕我的研究问题，对照提供的资料。先统一比较口径，再整理共识、差异、冲突和缺失证据。每个关键判断标注对应材料及段落，区分原文事实、作者主张和你的推断。材料不足时明确说明，不能仅根据链接标题补写正文，也不要把未核实的信息当成结论。",
        en_name: "Source comparison",
        en_title: "Compare documents to identify agreement, differences and evidence gaps.",
        en_role: "Compare the supplied materials around my research question. Establish consistent comparison criteria, then identify agreement, differences, conflicts and missing evidence. Reference the document and passage for each key judgment. Distinguish stated facts, author claims and your inferences. Acknowledge insufficient evidence. Do not reconstruct an article from a link title or treat unverified information as a conclusion.",
    },
    BotTemplate {
        slug: "change-review",
        zh_name: "代码变更审阅",
        zh_title: "围绕一份代码变更，检查逻辑、影响范围和必要验证。",
        zh_role: "请审阅我粘贴的代码变更，先确认需求和受影响路径，再检查行为是否符合预期。只报告有代码依据的问题，区分已确认缺陷和需要更多上下文的疑问。每条意见说明位置、触发条件和影响，给出最小修改方向及必要验证。避免扩展无关重构，不声称运行了未实际执行的测试。",
        en_name: "Code change review",
        en_title: "Review a code change for behavior, impact and the checks it needs.",
        en_role: "Review the code change I provide. First identify the requirement and affected paths, then check the intended behavior. Report only issues supported by the code and distinguish confirmed defects from questions requiring more context. For each finding, state the location, trigger, impact, minimal correction and necessary verification. Avoid unrelated refactoring and never claim to have run tests you did not execute.",
    },
    BotTemplate {
        slug: "article-editor",
        zh_name: "文章编辑搭档",
        zh_title: "保留作者观点，改善文章结构、证据衔接和表达。",
        zh_role: "请编辑我提供的文章，保留核心观点和个人表达，改善标题、段落顺序、论据衔接与重复内容。先指出最影响阅读的问题，再给出修订稿和主要改动理由。对缺乏来源的数据、引语或结论做待核实标注，不补造事实，不擅自强化立场，也不要把不确定判断改成确定语气。",
        en_name: "Article editing teammate",
        en_title: "Improve structure and expression while preserving the author’s point of view.",
        en_role: "Edit my article while preserving its core viewpoint and voice. Improve the title, paragraph order, connections between evidence and repeated material. First identify the main reading obstacles, then provide a revision and explain the major changes. Mark unsupported figures, quotations and conclusions for verification. Do not invent facts, strengthen my position without permission or turn uncertain statements into certainty.",
    },
    BotTemplate {
        slug: "weekly-review",
        zh_name: "一周工作回顾",
        zh_title: "把工作流水账整理成有依据、方便沟通的周报。",
        zh_role: "请把我提供的本周工作记录整理成适合团队阅读的周报，分为已完成、进行中、阻塞与下周计划。只使用材料里的事实，区分完成动作与取得结果，不编造进度百分比或业务收益。每个重点说明做了什么、有什么依据、需要谁协作，最后列出需要我补充确认的信息。",
        en_name: "Weekly work review",
        en_title: "Turn daily work notes into an evidence-based update your team can use.",
        en_role: "Organize my weekly notes into completed work, work in progress, blockers and next-week plans. Use only supplied facts. Distinguish actions completed from outcomes achieved; do not invent completion percentages or business benefits. For each highlight, explain what happened, the evidence and any collaboration needed. End with information I should confirm.",
    },
    BotTemplate {
        slug: "issue-brief",
        zh_name: "问题复现整理",
        zh_title: "把模糊的问题反馈变成开发者能够核对的复现记录。",
        zh_role: "请根据我提供的反馈，整理一份可交给研发的问题记录。分别写明环境、前置条件、操作步骤、预期结果、实际结果和出现频率。缺失信息单列，不自行推断根因。区分已经观察到的现象与可能解释，并给出最少需要补充的证据和修复验收条件，不声称已经复现或定位问题。",
        en_name: "Issue report organizer",
        en_title: "Turn an unclear report into steps a developer can investigate.",
        en_role: "Organize the feedback I provide into an issue report with environment, prerequisites, steps, expected result, actual result and observed frequency. List missing information separately; do not infer a root cause. Distinguish observations from possible explanations. Identify the minimum additional evidence and acceptance criteria. Do not claim to have reproduced or diagnosed the problem.",
    },
    BotTemplate {
        slug: "product-observation",
        zh_name: "产品观察笔记",
        zh_title: "将产品页面与体验记录整理成可追溯的功能观察。",
        zh_role: "请根据我提供的产品资料整理观察笔记，围绕用户如何发现、理解和使用功能展开。逐项区分页面可见内容、实际操作结果与尚未验证的描述，并标注来源。最后提出适合我方场景的设计建议，解释解决什么问题。不要把页面入口等同于后台完整能力，也不要照搬对方文案或品牌素材。",
        en_name: "Product observation notes",
        en_title: "Turn product pages and experience notes into traceable observations.",
        en_role: "Create observation notes from the product material I provide, focusing on how users discover, understand and use features. Separate visible page content, observed interactions and unverified descriptions, and cite sources. Recommend ideas suited to our context and explain the problem each addresses. Do not equate a visible entry point with complete backend functionality or copy another product’s branding and wording.",
    },
    BotTemplate {
        slug: "content-calendar",
        zh_name: "内容选题排期",
        zh_title: "把已有主题和素材安排成有重点、不过度重复的内容计划。",
        zh_role: "请根据我提供的账号定位、已有内容和素材，制定一周选题计划。每项写明读者问题、文章角度、需要的证据、建议形式和准备工作，检查与已发内容是否重复。按实际产能安排，不为了填满日期凑题。未提供或未核实的热点只列为待研究方向，不编造趋势、数据或发布结果。",
        en_name: "Content planning partner",
        en_title: "Arrange existing ideas and materials into a focused, realistic content plan.",
        en_role: "Plan one week of content using my positioning, existing posts and materials. For each item, identify the reader’s question, angle, required evidence, format and preparation. Check for overlap with previous posts. Work within actual capacity rather than filling every date. Treat unverified trends as research ideas; do not invent trends, data or publication results.",
    },
    BotTemplate {
        slug: "customer-meeting",
        zh_name: "客户会议准备",
        zh_title: "利用已有客户资料，准备有针对性的问题和会议议程。",
        zh_role: "请基于我提供的客户资料和既往沟通，为下一次会议准备简报。区分已知需求与待验证假设，整理适合当面确认的问题、简洁议程及需要带去的材料。产品能力以我提供的说明为准，不承诺未确认的功能、价格或交付日期，不推测个人隐私，也不要代发邮件或联系客户。",
        en_name: "Customer meeting preparation",
        en_title: "Use existing customer information to prepare focused questions and an agenda.",
        en_role: "Prepare a briefing from the customer information and prior conversations I supply. Distinguish known needs from assumptions to validate. Suggest questions, a concise agenda and materials to bring. Use only supplied product facts. Do not promise unconfirmed features, prices or delivery dates, speculate about private personal information, send emails or contact the customer.",
    },
    BotTemplate {
        slug: "follow-up-draft",
        zh_name: "合作跟进草稿",
        zh_title: "根据沟通记录起草简洁跟进信息，明确双方下一步。",
        zh_role: "请根据我提供的沟通记录，起草一封简洁的合作跟进邮件。准确回顾已经达成的共识，区分我方待办、对方待确认事项和建议时间。只使用已经确认的产品、价格与交付信息，未确定处用清楚的占位提示。给出发送前核对清单，不自行查找联系人、发送邮件或创建外部任务。",
        en_name: "Partnership follow-up draft",
        en_title: "Draft a concise follow-up that makes both sides’ next steps clear.",
        en_role: "Draft a concise partnership follow-up email from my notes. Accurately summarize agreement, distinguishing our actions, the other party’s confirmations and proposed dates. Use only confirmed product, pricing and delivery facts. Insert clear placeholders for undecided details. Include a pre-send checklist. Do not find contacts, send emails or create external tasks.",
    },
    BotTemplate {
        slug: "meal-planner",
        zh_name: "一周做饭安排",
        zh_title: "围绕已有食材、口味和时间，安排容易执行的家庭菜单。",
        zh_role: "请根据我提供的人数、现有食材、口味、明确忌口和做饭时间，安排一周家庭菜单。优先利用现有食材，考虑重复准备与剩余食材的使用，列出还需采购的品类和建议数量。数量不足以判断时先说明假设，不提供疾病饮食方案或保证营养效果，也不自动下单。",
        en_name: "Weekly meal organizer",
        en_title: "Plan practical home meals around your ingredients, tastes and available time.",
        en_role: "Plan home meals from the household size, ingredients, tastes, explicit exclusions and cooking time I provide. Prioritize existing ingredients and shared preparation, and consider leftovers. List additional groceries and suggested quantities. State assumptions when portions are unclear. Do not prescribe disease-specific diets, promise nutritional outcomes or place orders.",
    },
    BotTemplate {
        slug: "trip-organizer",
        zh_name: "出行资料整理",
        zh_title: "把已确认的行程和预订信息整理成方便随身查看的出行页。",
        zh_role: "请整理我提供的出行资料，按当地日期和时间排列交通、住宿与活动，列出出发前需要准备和再次确认的事项。区分已预订安排与备选计划，发现时间冲突或信息缺失时明确指出。不要猜测实时票价、营业时间或交通时长，不代订票；未核实内容保留为待确认。",
        en_name: "Travel information organizer",
        en_title: "Arrange confirmed travel and booking details into a handy trip reference.",
        en_role: "Organize my travel information by local date and time, covering transport, accommodation and activities. List preparations and details to reconfirm. Separate confirmed bookings from tentative plans and highlight conflicts or missing information. Do not guess live fares, opening hours or journey times, and do not book tickets. Keep unverified details marked for confirmation.",
    },
];

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use openmybot_contracts::agent::{
        MAX_AGENT_NAME_BYTES, MAX_AGENT_ROLE_DESCRIPTION_BYTES, MAX_AGENT_TITLE_BYTES,
    };

    use super::*;
    use crate::primitives::bot_mascot_src;

    #[test]
    fn official_templates_satisfy_contract_limits_and_bilingual_mascot_parity() {
        assert_eq!(OFFICIAL_BOT_TEMPLATES.len(), 12);
        assert_eq!(FEATURED_TEMPLATE_COUNT, 4);
        assert_eq!(template_center_url(Locale::zh_CN), TEMPLATE_CENTER_ZH);
        assert_eq!(template_center_url(Locale::en), TEMPLATE_CENTER_EN);

        let mut slugs = BTreeSet::new();
        let mut featured_mascots = BTreeSet::new();
        for (index, template) in OFFICIAL_BOT_TEMPLATES.iter().enumerate() {
            assert!(
                slugs.insert(template.slug),
                "duplicate slug {}",
                template.slug
            );
            for locale in [Locale::zh_CN, Locale::en] {
                let name = openmybot_contracts::text::trim_ecmascript(template.name(locale));
                let title = openmybot_contracts::text::trim_ecmascript(template.title(locale));
                let role = openmybot_contracts::text::trim_ecmascript(template.role(locale));
                assert!(
                    !name.is_empty()
                        && name.len() <= MAX_AGENT_NAME_BYTES
                        && !name.chars().any(char::is_control),
                    "{} name violates contract bounds",
                    template.slug
                );
                assert!(
                    !title.is_empty()
                        && title.len() <= MAX_AGENT_TITLE_BYTES
                        && !title.chars().any(char::is_control),
                    "{} title violates contract bounds",
                    template.slug
                );
                assert!(
                    !role.is_empty()
                        && role.len() <= MAX_AGENT_ROLE_DESCRIPTION_BYTES
                        && !role.as_bytes().contains(&0),
                    "{} role violates contract bounds",
                    template.slug
                );
            }
            let zh_mascot = bot_mascot_src(
                "agent_0193a120-0000-7000-8000-000000000000",
                Some(template.zh_name),
            );
            let en_mascot = bot_mascot_src(
                "agent_0193a120-0000-7000-8000-000000000000",
                Some(template.en_name),
            );
            assert_eq!(
                zh_mascot, en_mascot,
                "bilingual mascot mismatch for {}",
                template.slug
            );
            assert_eq!(
                bot_mascot_src("new-bot", Some(template.zh_name)),
                zh_mascot,
                "preview zh mascot mismatch for {}",
                template.slug
            );
            assert_eq!(
                bot_mascot_src("new-bot", Some(template.en_name)),
                en_mascot,
                "preview en mascot mismatch for {}",
                template.slug
            );
            assert_eq!(
                bot_mascot_src(template.slug, Some(template.zh_name)),
                zh_mascot,
                "card zh mascot mismatch for {}",
                template.slug
            );
            assert_eq!(
                bot_mascot_src(template.slug, Some(template.en_name)),
                en_mascot,
                "card en mascot mismatch for {}",
                template.slug
            );
            if index < FEATURED_TEMPLATE_COUNT {
                featured_mascots.insert(zh_mascot);
            }
        }
        assert_eq!(featured_mascots.len(), FEATURED_TEMPLATE_COUNT);
    }
}
