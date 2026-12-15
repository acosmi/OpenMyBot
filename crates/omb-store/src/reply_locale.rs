//! Owner-selected language for channel replies, independent of UI, host prompts and MCP.
//! A sender override wins over its matching receiver; an unset binding keeps v1 Chinese.

use crate::{ReplyTexts, StateLabels};
use std::collections::BTreeMap;
use uuid::Uuid;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChannelLocale {
    ZhCn,
    En,
    Ja,
    Ko,
    Es419,
    PtBr,
}

impl ChannelLocale {
    pub const ALL: [Self; 6] = [
        Self::ZhCn,
        Self::En,
        Self::Ja,
        Self::Ko,
        Self::Es419,
        Self::PtBr,
    ];

    pub const fn tag(self) -> &'static str {
        match self {
            Self::ZhCn => "zh-CN",
            Self::En => "en",
            Self::Ja => "ja",
            Self::Ko => "ko",
            Self::Es419 => "es-419",
            Self::PtBr => "pt-BR",
        }
    }

    /// Only exact, documented tags. No language inference from sender content.
    pub fn parse(tag: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|locale| locale.tag() == tag)
    }

    /// Only run_result rows use body as private typed metadata. Legacy rows have a NULL body.
    /// The old reader ignores this field for that kind and still composes the result in Chinese.
    pub(crate) fn snapshot(self) -> Option<String> {
        (self != Self::ZhCn).then(|| format!("{SNAPSHOT_PREFIX}{}", self.tag()))
    }

    pub(crate) fn from_snapshot(body: Option<&str>) -> Self {
        body.and_then(|s| s.strip_prefix(SNAPSHOT_PREFIX))
            .and_then(Self::parse)
            .unwrap_or(Self::ZhCn)
    }

    /// None uses the original caller-provided Chinese strings, including legacy test fixtures.
    pub fn messages(self) -> Option<&'static Messages> {
        match self {
            Self::ZhCn => None,
            Self::En => Some(&EN),
            Self::Ja => Some(&JA),
            Self::Ko => Some(&KO),
            Self::Es419 => Some(&ES_419),
            Self::PtBr => Some(&PT_BR),
        }
    }
}

const SNAPSHOT_PREFIX: &str = "omb:run-result:locale:v1:";

/// Parsed once at startup from the owner's local config, never from a platform payload.
#[derive(Default, Debug)]
pub struct BindingLocales(BTreeMap<Uuid, ChannelLocale>);

impl BindingLocales {
    pub fn parse(input: &BTreeMap<String, String>) -> Option<Self> {
        let mut entries = BTreeMap::new();
        for (id, tag) in input {
            let key = Uuid::parse_str(id).ok()?;
            if key.to_string() != *id || key.is_nil() {
                return None;
            }
            entries.insert(key, ChannelLocale::parse(tag)?);
        }
        Some(Self(entries))
    }

    pub fn resolve(&self, sender: Uuid, receiver: Option<Uuid>) -> ChannelLocale {
        self.0
            .get(&sender)
            .or_else(|| receiver.and_then(|id| self.0.get(&id)))
            .copied()
            .unwrap_or(ChannelLocale::ZhCn)
    }

    /// Expiration is a single SQL statement over potentially different bindings. An explicit
    /// Chinese override must remain distinguishable from a missing key in this lookup.
    pub(crate) fn expiry_notices(&self, default: &str) -> serde_json::Value {
        serde_json::Value::Object(
            self.0
                .iter()
                .map(|(id, locale)| {
                    let message = locale.messages().map_or(default, |text| text.expired);
                    (id.to_string(), serde_json::Value::from(message))
                })
                .collect(),
        )
    }
}

/// Typed keys keep all locale catalogs complete at compile time.
pub struct Messages {
    pub replies: ReplyTexts<'static>,
    pub paired: &'static str,
    pub expired: &'static str,
    pub result_unknown: &'static str,
    pub artifacts: &'static str,
}

static EN: Messages = Messages {
    replies: ReplyTexts {
        help: "OpenMyBot is ready. Send a message to start work in the linked workspace. Use /status to check progress, /cancel to cancel the current task, or /help to see this message.",
        already_bound: "Already linked.",
        unknown_command: "Unknown command. Send /help for available commands.",
        cancel_requested: "Cancellation requested for the current task.",
        cancel_none: "No task is running.",
        status: "Connected: {channel}. Workspace: {dir}. Last run: {state}. Pending: {pending}. Last interruption: {gap}.",
        states: StateLabels {
            none: "none",
            queued: "queued",
            running: "in progress",
            conflict: "conflict",
            expired: "expired",
            cancelled: "cancelled",
            succeeded: "completed",
            failed: "failed",
            reconciliation: "needs verification",
        },
        outside_window: "Message not processed: its timestamp is outside the accepted time window.",
        too_long: "Message not processed: it was too long.",
        unsupported: "Message not processed: only text is supported.",
        queue_full: "The queue is full. Please send your message again later.",
    },
    paired: "Linked to workspace {name}. Send /help to see the commands.",
    expired: "Your message expired after waiting more than 24 hours without being processed.",
    result_unknown: "Result unknown. Check locally with openmybot status --run {run_id}",
    artifacts: "\nFiles: ",
};

static JA: Messages = Messages {
    replies: ReplyTexts {
        help: "OpenMyBot の準備ができました。メッセージを送ると、連携済みのワークスペースで作業を開始します。進捗の確認は /status、実行中のタスクのキャンセルは /cancel、この案内の再表示は /help を送信してください。",
        already_bound: "すでに連携済みです。",
        unknown_command: "不明なコマンドです。/help でコマンドを確認してください。",
        cancel_requested: "実行中のタスクのキャンセルをリクエストしました。",
        cancel_none: "実行中のタスクはありません。",
        status: "接続中：{channel}。ワークスペース：{dir}。前回の実行：{state}。待機中：{pending} 件。直近の中断：{gap}。",
        states: StateLabels {
            none: "なし",
            queued: "待機中",
            running: "進行中",
            conflict: "競合",
            expired: "期限切れ",
            cancelled: "キャンセル済み",
            succeeded: "完了",
            failed: "失敗",
            reconciliation: "要確認",
        },
        outside_window: "受信可能な時間範囲外のため、メッセージを処理しませんでした。",
        too_long: "メッセージが長すぎるため、処理しませんでした。",
        unsupported: "テキスト以外のメッセージは処理できません。",
        queue_full: "待機中のメッセージが上限に達しました。しばらくしてから再送してください。",
    },
    paired: "ワークスペース {name} と連携しました。/help でコマンドを確認できます。",
    expired: "24 時間を過ぎても処理されなかったため、メッセージの有効期限が切れました。",
    result_unknown: "結果が不明です。ローカルで次のコマンドを実行して確認してください：openmybot status --run {run_id}",
    artifacts: "\n成果物：",
};

static KO: Messages = Messages {
    replies: ReplyTexts {
        help: "OpenMyBot이 준비되었습니다. 메시지를 보내면 연결된 작업 공간에서 작업을 시작합니다. 진행 상황은 /status, 현재 작업 취소는 /cancel, 이 안내를 다시 보려면 /help 명령어를 보내세요.",
        already_bound: "이미 연결되어 있습니다.",
        unknown_command: "알 수 없는 명령어입니다. /help 명령어로 목록을 확인하세요.",
        cancel_requested: "현재 작업의 취소를 요청했습니다.",
        cancel_none: "진행 중인 작업이 없습니다.",
        status: "연결됨: {channel}. 작업 공간: {dir}. 최근 실행: {state}. 대기 중: {pending}건. 최근 중단: {gap}.",
        states: StateLabels {
            none: "없음",
            queued: "대기 중",
            running: "진행 중",
            conflict: "충돌",
            expired: "만료됨",
            cancelled: "취소됨",
            succeeded: "완료",
            failed: "실패",
            reconciliation: "확인 필요",
        },
        outside_window: "메시지의 전송 시각이 허용 범위를 벗어나 처리하지 않았습니다.",
        too_long: "메시지가 너무 길어 처리하지 않았습니다.",
        unsupported: "텍스트 메시지만 처리할 수 있습니다.",
        queue_full: "대기열이 가득 찼습니다. 잠시 후 메시지를 다시 보내세요.",
    },
    paired: "작업 공간 {name}에 연결했습니다. /help 명령어로 목록을 확인하세요.",
    expired: "메시지가 24시간 넘게 처리되지 않아 만료되었습니다.",
    result_unknown: "결과를 알 수 없습니다. 로컬에서 다음 명령어로 확인하세요: openmybot status --run {run_id}",
    artifacts: "\n결과 파일: ",
};

static ES_419: Messages = Messages {
    replies: ReplyTexts {
        help: "OpenMyBot está listo. Envía un mensaje para empezar a trabajar en el espacio vinculado. Usa /status para consultar el estado, /cancel para cancelar la tarea actual y /help para volver a ver esta ayuda.",
        already_bound: "La cuenta ya está vinculada.",
        unknown_command: "No se reconoce el comando. Envía /help para ver la lista de comandos.",
        cancel_requested: "Se solicitó la cancelación de la tarea actual.",
        cancel_none: "No hay ninguna tarea en curso.",
        status: "Canal conectado: {channel}. Espacio de trabajo: {dir}. Última ejecución: {state}. Mensajes pendientes: {pending}. Última interrupción: {gap}.",
        states: StateLabels {
            none: "sin registros",
            queued: "en cola",
            running: "en curso",
            conflict: "conflicto",
            expired: "venció",
            cancelled: "cancelada",
            succeeded: "completada",
            failed: "fallida",
            reconciliation: "requiere verificación",
        },
        outside_window: "No se procesó el mensaje porque la hora de envío está fuera del intervalo permitido.",
        too_long: "No se procesó el mensaje porque es demasiado largo.",
        unsupported: "No se procesó el mensaje. Solo se admite texto.",
        queue_full: "La cola está llena. Vuelve a enviar el mensaje más tarde.",
    },
    paired: "Se vinculó el espacio de trabajo {name}. Envía /help para ver los comandos.",
    expired: "El mensaje venció tras más de 24 horas en espera sin que se procesara.",
    result_unknown: "Se desconoce el resultado. Verifica el estado en tu equipo con openmybot status --run {run_id}",
    artifacts: "\nArchivos: ",
};

static PT_BR: Messages = Messages {
    replies: ReplyTexts {
        help: "O OpenMyBot está pronto. Envie uma mensagem para iniciar o trabalho no espaço vinculado. Use /status para consultar o andamento, /cancel para cancelar a tarefa atual e /help para ver esta ajuda novamente.",
        already_bound: "A conta já está vinculada.",
        unknown_command: "Comando desconhecido. Envie /help para ver a lista de comandos.",
        cancel_requested: "O cancelamento da tarefa atual foi solicitado.",
        cancel_none: "Não há nenhuma tarefa em andamento.",
        status: "Canal conectado: {channel}. Espaço de trabalho: {dir}. Última execução: {state}. Mensagens pendentes: {pending}. Última interrupção: {gap}.",
        states: StateLabels {
            none: "sem registros",
            queued: "na fila",
            running: "em andamento",
            conflict: "conflito",
            expired: "expirada",
            cancelled: "cancelada",
            succeeded: "concluída",
            failed: "falhou",
            reconciliation: "requer verificação",
        },
        outside_window: "A mensagem não foi processada porque o horário de envio está fora do intervalo permitido.",
        too_long: "A mensagem não foi processada porque é muito longa.",
        unsupported: "A mensagem não foi processada. Somente mensagens de texto são aceitas.",
        queue_full: "A fila está cheia. Envie a mensagem novamente mais tarde.",
    },
    paired: "Espaço de trabalho {name} vinculado. Envie /help para ver os comandos.",
    expired: "A mensagem expirou depois de mais de 24 horas sem ser processada.",
    result_unknown: "Resultado desconhecido. Confira no seu computador com openmybot status --run {run_id}",
    artifacts: "\nArquivos: ",
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn language_is_bound_to_uuids_not_channel_names_or_text() {
        let receiver = Uuid::now_v7();
        let sender = Uuid::now_v7();
        let other = Uuid::now_v7();
        let entries = BTreeMap::from([
            (receiver.to_string(), "ja".into()),
            (sender.to_string(), "zh-CN".into()),
        ]);
        let map = BindingLocales::parse(&entries).unwrap();
        assert_eq!(map.resolve(sender, Some(receiver)), ChannelLocale::ZhCn);
        assert_eq!(map.resolve(other, Some(receiver)), ChannelLocale::Ja);
        assert_eq!(map.resolve(other, None), ChannelLocale::ZhCn);
        assert_eq!(map.expiry_notices("default")[sender.to_string()], "default");
        for (key, tag) in [
            (sender.to_string(), "fr"),
            ("telegram".into(), "en"),
            (Uuid::nil().to_string(), "ja"),
        ] {
            assert!(BindingLocales::parse(&BTreeMap::from([(key, tag.to_string())])).is_none());
        }
    }

    #[test]
    fn versions_and_tags_are_closed_legacy_and_unknown_are_chinese() {
        for locale in ChannelLocale::ALL {
            assert_eq!(
                ChannelLocale::from_snapshot(locale.snapshot().as_deref()),
                locale
            );
            assert_eq!(ChannelLocale::parse(locale.tag()), Some(locale));
        }
        for body in [
            None,
            Some(""),
            Some("ko"),
            Some("omb:run-result:locale:v2:ko"),
            Some("omb:run-result:locale:v1:ja\ninvalid"),
            Some("omb:run-result:locale:v1:de"),
        ] {
            assert_eq!(ChannelLocale::from_snapshot(body), ChannelLocale::ZhCn);
        }
    }

    #[test]
    fn every_translation_has_complete_placeholders_and_literal_commands() {
        fn keys(template: &str) -> Vec<&str> {
            let mut result = template
                .split('{')
                .skip(1)
                .map(|s| s.split_once('}').unwrap().0)
                .collect::<Vec<_>>();
            result.sort_unstable();
            result
        }
        for locale in ChannelLocale::ALL {
            if locale == ChannelLocale::ZhCn {
                continue;
            }
            let m = locale.messages().unwrap();
            let r = &m.replies;
            assert_eq!(
                keys(r.status),
                ["channel", "dir", "gap", "pending", "state"]
            );
            assert_eq!(keys(m.paired), ["name"]);
            assert_eq!(keys(m.result_unknown), ["run_id"]);
            assert!(m.result_unknown.contains("openmybot status --run {run_id}"));
            assert!(m.paired.contains("/help") && r.unknown_command.contains("/help"));
            for cmd in ["/status", "/cancel", "/help"] {
                assert_eq!(r.help.matches(cmd).count(), 1);
            }
            assert!(m.expired.contains("24"));
            let s = &r.states;
            for value in [
                r.already_bound,
                r.cancel_requested,
                r.cancel_none,
                r.outside_window,
                r.too_long,
                r.unsupported,
                r.queue_full,
                m.artifacts,
                s.none,
                s.queued,
                s.running,
                s.conflict,
                s.expired,
                s.cancelled,
                s.succeeded,
                s.failed,
                s.reconciliation,
            ] {
                assert!(!value.trim().is_empty());
            }
        }
    }
}
