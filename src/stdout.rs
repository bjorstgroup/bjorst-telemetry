//! The stdout fmt layer's formatters: every value is scrubbed before it is
//! written.
//!
//! Scrubbing happens per value, in the field visitor, never over the finished
//! line: a value cannot break the line's JSON, and numbers and booleans keep
//! their type. Field names, the target, the level and span names are static
//! code, not data, and pass untouched.

use std::{error::Error, fmt};

use tracing::{
    field::{Field, Visit},
    span::Record,
    Event, Subscriber,
};
use tracing_log::NormalizeEvent;
use tracing_subscriber::{
    field::{MakeVisitor, RecordFields, VisitFmt, VisitOutput},
    fmt::{
        format::{DefaultVisitor, FormatEvent, FormatFields, JsonVisitor, Writer},
        time::{FormatTime, SystemTime},
        FmtContext, FormattedFields,
    },
    registry::{LookupSpan, SpanRef},
};

use crate::scrub::scrub;

/// A field visitor that scrubs each string, `Debug`, `Display` and error value
/// before handing it to `V`. Numbers and booleans pass through typed.
pub(crate) struct Scrubbed<V>(V);

impl<V: Visit> Visit for Scrubbed<V> {
    fn record_str(&mut self, field: &Field, value: &str) {
        self.0.record_str(field, &scrub(value));
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        let text = format!("{value:?}");
        self.0
            .record_debug(field, &format_args!("{}", scrub(&text)));
    }

    /// Each error in the chain is scrubbed, and `V` still sees a chain, so it
    /// renders sources as it always has.
    fn record_error(&mut self, field: &Field, value: &(dyn Error + 'static)) {
        self.0.record_error(field, &ScrubbedError::of(value));
    }

    fn record_f64(&mut self, field: &Field, value: f64) {
        self.0.record_f64(field, value);
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        self.0.record_i64(field, value);
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.0.record_u64(field, value);
    }

    fn record_i128(&mut self, field: &Field, value: i128) {
        self.0.record_i128(field, value);
    }

    fn record_u128(&mut self, field: &Field, value: u128) {
        self.0.record_u128(field, value);
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.0.record_bool(field, value);
    }
}

impl<V: VisitOutput<fmt::Result>> VisitOutput<fmt::Result> for Scrubbed<V> {
    fn finish(self) -> fmt::Result {
        self.0.finish()
    }
}

impl<V: VisitFmt> VisitFmt for Scrubbed<V> {
    fn writer(&mut self) -> &mut dyn fmt::Write {
        self.0.writer()
    }
}

/// An error chain with every message scrubbed.
#[derive(Debug)]
struct ScrubbedError {
    text: String,
    source: Option<Box<ScrubbedError>>,
}

impl ScrubbedError {
    fn of(error: &(dyn Error + 'static)) -> Self {
        Self {
            text: scrub(&error.to_string()).into_owned(),
            source: error.source().map(|source| Box::new(Self::of(source))),
        }
    }
}

impl fmt::Display for ScrubbedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

impl Error for ScrubbedError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        self.source.as_deref().map(|source| source as _)
    }
}

/// `DefaultFields`, scrubbed: the field formatter for the compact and default
/// formats, for event and span fields alike.
pub(crate) struct ScrubbedFields;

impl<'a> MakeVisitor<Writer<'a>> for ScrubbedFields {
    type Visitor = Scrubbed<DefaultVisitor<'a>>;

    fn make_visitor(&self, target: Writer<'a>) -> Self::Visitor {
        Scrubbed(DefaultVisitor::new(target, true))
    }
}

/// `JsonFields`, scrubbed: span fields, stored as a JSON object.
pub(crate) struct ScrubbedJsonFields;

impl<'a> FormatFields<'a> for ScrubbedJsonFields {
    fn format_fields<R: RecordFields>(&self, mut writer: Writer<'_>, fields: R) -> fmt::Result {
        let mut visitor = Scrubbed(JsonVisitor::new(&mut writer));
        fields.record(&mut visitor);
        visitor.finish()
    }

    /// A field recorded on a live span: merged into the stored object, which
    /// stays one valid object.
    fn add_fields(
        &self,
        current: &'a mut FormattedFields<Self>,
        fields: &Record<'_>,
    ) -> fmt::Result {
        if current.is_empty() {
            return self.format_fields(current.as_writer(), fields);
        }
        let mut added = String::new();
        self.format_fields(Writer::new(&mut added), fields)?;
        let mut merged = json_object(current)?;
        merged.extend(json_object(&added)?);
        current.fields = serde_json::to_string(&merged).map_err(|_| fmt::Error)?;
        Ok(())
    }
}

fn json_object(text: &str) -> Result<serde_json::Map<String, serde_json::Value>, fmt::Error> {
    serde_json::from_str(text).map_err(|_| fmt::Error)
}

/// One JSON object per line, shaped as `tracing_subscriber`'s JSON format
/// (`timestamp`, `level`, `fields`, `target`, `span`, `spans`), with the event
/// fields recorded through [`Scrubbed`]. Span fields are read as stored by
/// [`ScrubbedJsonFields`].
pub(crate) struct ScrubbedJson;

impl<S, N> FormatEvent<S, N> for ScrubbedJson
where
    S: Subscriber + for<'a> LookupSpan<'a>,
    N: for<'w> FormatFields<'w> + 'static,
{
    fn format_event(
        &self,
        ctx: &FmtContext<'_, S, N>,
        mut writer: Writer<'_>,
        event: &Event<'_>,
    ) -> fmt::Result {
        // A `log` record bridged into tracing names its real target here.
        let normalized = event.normalized_metadata();
        let meta = normalized.as_ref().unwrap_or_else(|| event.metadata());

        let mut timestamp = String::new();
        SystemTime.format_time(&mut Writer::new(&mut timestamp))?;
        let mut fields = String::new();
        let mut visitor = Scrubbed(JsonVisitor::new(&mut fields));
        event.record(&mut visitor);
        visitor.finish()?;

        write!(
            writer,
            "{{\"timestamp\":{},\"level\":{},\"fields\":{fields},\"target\":{}",
            json(&timestamp)?,
            json(meta.level().as_str())?,
            json(meta.target())?,
        )?;
        let current = event
            .parent()
            .and_then(|id| ctx.span(id))
            .or_else(|| ctx.lookup_current());
        if let Some(span) = current {
            write!(
                writer,
                ",\"span\":{},\"spans\":[",
                span_json::<S, N>(&span)?
            )?;
            for (i, span) in span.scope().from_root().enumerate() {
                let comma = if i == 0 { "" } else { "," };
                write!(writer, "{comma}{}", span_json::<S, N>(&span)?)?;
            }
            writer.write_char(']')?;
        }
        writeln!(writer, "}}")
    }
}

fn json(value: &str) -> Result<String, fmt::Error> {
    serde_json::to_string(value).map_err(|_| fmt::Error)
}

/// A span's stored fields plus its `name`.
fn span_json<S, N>(span: &SpanRef<'_, S>) -> Result<String, fmt::Error>
where
    S: for<'a> LookupSpan<'a>,
    N: for<'w> FormatFields<'w> + 'static,
{
    let mut object = match span.extensions().get::<FormattedFields<N>>() {
        // Not expected: the fields are stored by `ScrubbedJsonFields`. Say so
        // rather than lose the line.
        Some(stored) if !stored.is_empty() => json_object(stored).unwrap_or_else(|_| {
            serde_json::Map::from_iter([("field_error".into(), "unreadable span fields".into())])
        }),
        _ => serde_json::Map::new(),
    };
    object.insert("name".into(), span.metadata().name().into());
    serde_json::to_string(&object).map_err(|_| fmt::Error)
}
