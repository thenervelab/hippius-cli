//! The grammar of `hippius support`.

use std::path::PathBuf;

use clap::{Args, Subcommand, ValueEnum};

use crate::cli::values::{Spaces, is_uuid, label};
use crate::cli::{
    ListArgs, MESSAGE_ID, SUPPORT_EXAMPLES, TICKET_ID, examples, examples_with_guide, number,
};

#[derive(Debug, Subcommand)]
pub(crate) enum Support {
    /// Open, list, read, reply to, and close support tickets, and read and attach files to
    /// their messages
    #[command(subcommand)]
    #[command(after_help = examples_with_guide(SUPPORT_EXAMPLES, "/use/console/support"))]
    Tickets(Tickets),
}

#[derive(Debug, Subcommand)]
pub(crate) enum Tickets {
    /// The signed-in user's tickets, newest activity first, one page at a time
    #[command(after_help = examples(&[
        "hippius support tickets list",
        "hippius support tickets list --status open",
        "hippius support tickets list --search invoice --priority urgent",
        "hippius support tickets list --needs-reply --sort -priority",
        "hippius support tickets list --all",
    ]))]
    List(TicketList),
    /// One ticket, with its messages
    #[command(after_help = examples(&[
        "hippius support tickets get 42",
    ]))]
    Get {
        /// The ticket id, from hippius support tickets list
        #[arg(value_parser = number(TICKET_ID))]
        ticket_id: u64,
    },
    /// Open a ticket that a person on the support team reads; needs --yes
    ///
    /// The message is read from a file, or from stdin with --body-file -, never from argv. A
    /// subject, message, category, resource type, or resource id that holds an API token,
    /// HIPPIUS_TOKEN or one the config file stores, as it is, quoted, percent-encoded, or split
    /// by whitespace, or an access key whose checksum holds, is refused before anything is
    /// sent. The check catches an accident, such as a pasted config file, not a secret encoded
    /// on purpose.
    #[command(after_help = examples(&[
        "hippius support tickets create --subject Refund --body-file message.txt --yes",
        "hippius support tickets create --subject Down --priority urgent --body-file message.txt --yes",
        "hippius support tickets create --subject Down --category general --resource-type vm \
         --resource-id vm_1 --body-file message.txt --yes",
        "hippius --dry-run support tickets create --subject Refund --body-file message.txt",
    ]))]
    Create(TicketCreate),
    /// Add a message to a ticket
    ///
    /// The message is read as for create. A reply is not confirmed: the ticket already exists,
    /// and a person reads the reply there. A message that holds an API token, HIPPIUS_TOKEN or
    /// one the config file stores, or an access key, is refused, as it is for create. Each
    /// reply is sent with a client_msg_id, a new UUID unless --client-msg-id gives one; a dry
    /// run shows it in the body.
    #[command(after_help = examples(&[
        "hippius support tickets reply 42 --body-file message.txt",
        "hippius support tickets reply 42 --body-file message.txt \
         --client-msg-id 3f2c9a1e-7b4d-4e8a-9c01-5d6e7f8a9b0c",
    ]))]
    Reply {
        /// The ticket id, from hippius support tickets list
        #[arg(value_parser = number(TICKET_ID))]
        ticket_id: u64,
        #[command(flatten)]
        body: TicketBody,
        /// The client_msg_id to send, a UUID; without it each run sends a new one
        ///
        /// Pass the one a failed run or a dry run printed, to send the reply again under the
        /// same id. The API documents client_msg_id as a string of at most 64 characters and
        /// does not say what it does with an id it has seen, so a second run may still post
        /// the reply twice: check hippius support tickets messages list first.
        #[arg(long, value_name = "UUID", value_parser = client_msg_id)]
        client_msg_id: Option<String>,
    },
    /// Close a ticket; needs --yes
    ///
    /// Closing is the one change a customer makes to a ticket: its priority and assignee are
    /// the support team's. It reads the ticket first, so the question names its subject; a
    /// ticket already closed is a conflict, and nothing else is sent. A closed ticket stays
    /// readable.
    #[command(after_help = examples(&[
        "hippius support tickets update 42 --status closed --yes",
    ]))]
    Update {
        /// The ticket id, from hippius support tickets list
        #[arg(value_parser = number(TICKET_ID))]
        ticket_id: u64,
        /// The new status; closed is the one a customer may set
        #[arg(long)]
        status: TicketUpdateStatus,
    },
    /// A ticket's messages, yours and the support team's, and the files attached to yours
    #[command(subcommand)]
    #[command(after_help = examples(&[
        "hippius support tickets messages list 42",
        "hippius support tickets messages attach 42 3 --file screenshot.png --yes",
    ]))]
    Messages(TicketMessages),
}

#[derive(Debug, Subcommand)]
pub(crate) enum TicketMessages {
    /// A ticket's public messages, one page at a time
    ///
    /// The support team's internal notes are not shown. Add a message with
    /// hippius support tickets reply.
    #[command(after_help = examples(&[
        "hippius support tickets messages list 42",
        "hippius support tickets messages list 42 --all",
    ]))]
    List {
        /// The ticket id, from hippius support tickets list
        #[arg(value_parser = number(TICKET_ID))]
        ticket_id: u64,
        #[command(flatten)]
        list: ListArgs,
    },
    /// Attach a file to a message of a ticket, for the support team to read; needs --yes
    ///
    /// Sends the file as a multipart/form-data upload to the message, such as the one hippius
    /// support tickets reply answered with. The file is checked before anything is sent, the
    /// dry run included: it must hold 1 to 5000000 bytes (5 MB), and be a PNG, JPEG, GIF,
    /// WebP, or PDF file by its first bytes, or UTF-8 text, sent as text/plain with
    /// charset=utf-8; the file name is not looked at. The API documents no size or type
    /// limit, so these are hippius's own: the support chat's 5 MB for pictures, with PDF and
    /// text added. The server may still refuse a file that passes these checks. A file that
    /// holds an API token, as it is or split by whitespace, or an access key, is refused, as a
    /// ticket's text is: the bytes are read as text, so a token in an image's metadata or an
    /// uncompressed PDF is found, but not one shown in a screenshot. A quote, a backslash, a
    /// control character, or a character that changes how text reads, such as a bidi
    /// override, is sent as _ in the file name. The question names the file, its size and
    /// type, the message, and the ticket.
    /// A dry run shows the file's name, type, and size in place of its bytes.
    #[command(after_help = examples(&[
        "hippius support tickets messages attach 42 3 --file screenshot.png --yes",
        "hippius --dry-run support tickets messages attach 42 3 --file vm.log",
    ]))]
    Attach(MessageAttach),
}

/// The file `hippius support tickets messages attach` sends, and the message it goes to.
#[derive(Debug, Args)]
pub(crate) struct MessageAttach {
    /// The ticket id, from hippius support tickets list
    #[arg(value_parser = number(TICKET_ID))]
    pub(crate) ticket_id: u64,
    /// The message id, from hippius support tickets messages list
    #[arg(value_parser = number(MESSAGE_ID))]
    pub(crate) message_id: u64,
    /// The file to attach, sent under its own name
    ///
    /// It is read only as a regular file, never through a symlink. stdin is refused: an
    /// attachment needs a file name, and the question may read the terminal.
    #[arg(long, value_name = "PATH", value_parser = attachment_file)]
    pub(crate) file: PathBuf,
}

/// The status a customer may give a ticket. Swagger's `TicketUpdate.status` lists four, but
/// the server restricts the staff fields to staff, and the console's only customer update
/// is `{"status": "closed"}`, so that is the one value offered.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum TicketUpdateStatus {
    Closed,
}

impl TicketUpdateStatus {
    pub(crate) fn code(self) -> &'static str {
        match self {
            Self::Closed => "closed",
        }
    }
}

#[derive(Debug, Args)]
pub(crate) struct TicketList {
    /// Only the tickets in this status
    #[arg(long)]
    pub(crate) status: Option<TicketStatus>,
    /// Only the tickets whose subject or messages hold this text
    #[arg(long, value_name = "TEXT", value_parser = search_text)]
    pub(crate) search: Option<String>,
    /// Only the tickets of this priority
    #[arg(long)]
    pub(crate) priority: Option<TicketPriority>,
    /// Only the tickets of this category, one line of 1 to 50 characters, as create takes it
    #[arg(long, value_parser = ticket_category)]
    pub(crate) category: Option<String>,
    /// Only the tickets whose last message is yours, which wait for the support team's reply
    #[arg(long)]
    pub(crate) needs_reply: bool,
    /// The order, reversed by a leading -; when left out, the newest activity comes first
    #[arg(long, value_name = "FIELD", allow_hyphen_values = true)]
    pub(crate) sort: Option<TicketSort>,
    #[command(flatten)]
    pub(crate) list: ListArgs,
}

/// The `ordering` values of swagger's `support_tickets_list`, each ascending or, with a
/// leading `-` as the API's ordering filter reads it, descending. The API ignores a value it
/// does not know, so only these are taken.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum TicketSort {
    #[value(name = "needs_reply")]
    NeedsReply,
    #[value(name = "-needs_reply")]
    NeedsReplyDescending,
    #[value(name = "priority")]
    Priority,
    #[value(name = "-priority")]
    PriorityDescending,
    #[value(name = "status")]
    Status,
    #[value(name = "-status")]
    StatusDescending,
}

impl TicketSort {
    pub(crate) fn code(self) -> &'static str {
        match self {
            Self::NeedsReply => "needs_reply",
            Self::NeedsReplyDescending => "-needs_reply",
            Self::Priority => "priority",
            Self::PriorityDescending => "-priority",
            Self::Status => "status",
            Self::StatusDescending => "-status",
        }
    }
}

/// The ticket statuses of swagger's `support_tickets_list` filter.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum TicketStatus {
    Open,
    Pending,
    Resolved,
    Closed,
}

impl TicketStatus {
    pub(crate) fn code(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Pending => "pending",
            Self::Resolved => "resolved",
            Self::Closed => "closed",
        }
    }
}

#[derive(Debug, Args)]
pub(crate) struct TicketCreate {
    /// The subject line, 1 to 255 characters
    #[arg(long, value_parser = ticket_subject)]
    pub(crate) subject: String,
    /// How urgent it is; without it the server picks the default
    #[arg(long)]
    pub(crate) priority: Option<TicketPriority>,
    /// The ticket's category, one line of 1 to 50 characters
    ///
    /// Free text: the API lists no categories. The Hippius desktop app offers billing,
    /// storage, and general.
    #[arg(long, value_parser = ticket_category)]
    pub(crate) category: Option<String>,
    /// The kind of resource the ticket is about, one line of 1 to 50 characters
    ///
    /// Free text: the API lists no resource types.
    #[arg(long, value_parser = ticket_resource_type)]
    pub(crate) resource_type: Option<String>,
    /// The id of the resource the ticket is about, one line of 1 to 255 characters
    #[arg(long, value_parser = ticket_resource_id)]
    pub(crate) resource_id: Option<String>,
    #[command(flatten)]
    pub(crate) body: TicketBody,
}

/// `--body-file`, the message of a new ticket or of a reply.
#[derive(Debug, Args)]
pub(crate) struct TicketBody {
    /// The file holding the message, or - for stdin; it must not be blank
    ///
    /// It is read only as a regular file, never through a symlink; /dev/stdin and <(...) are
    /// refused, so pass - for stdin.
    #[arg(long, value_name = "PATH")]
    pub(crate) body_file: PathBuf,
}

/// The ticket priorities of swagger's `TicketCreate`, which its `support_tickets_list`
/// filter lists too.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum TicketPriority {
    Low,
    Normal,
    High,
    Urgent,
}

impl TicketPriority {
    pub(crate) fn code(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Normal => "normal",
            Self::High => "high",
            Self::Urgent => "urgent",
        }
    }
}

/// `--file` of an attachment: any path but `-`, which every other file flag takes for stdin.
fn attachment_file(value: &str) -> Result<PathBuf, String> {
    if value == "-" {
        return Err("an attachment is read from a file, not stdin; pass its path".to_owned());
    }
    Ok(PathBuf::from(value))
}

/// A ticket subject. Swagger's `TicketCreate.subject` is 1 to 255 characters, and the
/// server trims it, so a blank one is refused here rather than by a 400 after the question.
/// A subject is a [`label`].
fn ticket_subject(value: &str) -> Result<String, String> {
    label(value, 1..=255, Spaces::Kept, "a subject")
}

/// `--category`. Swagger's `TicketCreate.category` is a string of at most 50 characters with
/// no list of values, so any [`label`] that long is taken.
fn ticket_category(value: &str) -> Result<String, String> {
    label(value, 1..=50, Spaces::Kept, "a category")
}

/// `--search` of a ticket list. Swagger's `search` is a string with no length, so any
/// [`label`] is taken but an empty or blank one, which would match every ticket.
fn search_text(value: &str) -> Result<String, String> {
    if value.trim().is_empty() {
        return Err(
            "a search text is not blank; leave out --search to list every ticket".to_owned(),
        );
    }
    label(value, 0..=usize::MAX, Spaces::Kept, "a search text")
}

/// `--resource-type`. Swagger's `TicketCreate.resource_type` is a string of at most 50
/// characters with no list of values, so any [`label`] that long is taken.
fn ticket_resource_type(value: &str) -> Result<String, String> {
    label(value, 1..=50, Spaces::Kept, "a resource type")
}

/// `--resource-id`. Swagger's `TicketCreate.resource_id` is a string of at most 255
/// characters, and a person reads it on the ticket, so it is a [`label`].
fn ticket_resource_id(value: &str) -> Result<String, String> {
    label(value, 1..=255, Spaces::Kept, "a resource id")
}

/// `--client-msg-id`: a UUID, as each reply makes one. Swagger allows any string of at most 64
/// characters; a UUID is 36, so the id a run printed always fits.
fn client_msg_id(value: &str) -> Result<String, String> {
    if is_uuid(value) {
        Ok(value.to_owned())
    } else {
        Err(
            "a client_msg_id is a UUID such as `3f2c9a1e-7b4d-4e8a-9c01-5d6e7f8a9b0c`, as a reply \
             prints it"
                .to_owned(),
        )
    }
}
