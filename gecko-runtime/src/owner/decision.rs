//! Whether a program may use a connection or a folder now, and what a person is shown to decide
//! it.

use std::collections::{BTreeMap, BTreeSet};

use gecko_engine::sandbox::observe::digest;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::files::config::{Folder, Folders};
use crate::files::layer::FILES;
use crate::http::config::{Connection, Connections, HttpMethod};
use crate::http::layer::HTTP;

use super::approvals::{Approvals, Subject};
use super::named::Found;

/// What a scope names, when it is one that the host answers itself. Such a scope is off until a
/// person turns it on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HostScope<'a> {
    Connection(&'a str),
    Folder(&'a str),
}

impl<'a> HostScope<'a> {
    pub(crate) fn of(scope: &'a str) -> Option<Self> {
        let (extension, name) = scope.split_once(':').unwrap_or((scope, ""));
        match extension {
            HTTP => Some(HostScope::Connection(name)),
            FILES => Some(HostScope::Folder(name)),
            _ => None,
        }
    }

    /// What it names, in a word.
    pub(crate) fn noun(self) -> &'static str {
        match self {
            HostScope::Connection(_) => "connection",
            HostScope::Folder(_) => "folder",
        }
    }
}

/// Why a playbook may not use a connection or a folder it declares.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum PermissionReason {
    /// Nobody turned it on on this computer.
    NotApproved,
    /// It was turned on for another program, other scopes, or another form of the connection or
    /// folder.
    Changed,
    /// `gecko.toml` has no such connection.
    NoConnection,
    /// `gecko.toml` has no such folder.
    NoFolder,
    /// The connection or folder, or the approvals, cannot be read or are refused. The host's log and
    /// `gecko doctor` say why.
    NotReady,
}

impl PermissionReason {
    /// What a playbook that calls `scope` anyway is told.
    pub(crate) fn refusal(self, scope: &str) -> String {
        let noun = HostScope::of(scope).map_or("connection", HostScope::noun);
        let why = match self {
            Self::NotApproved => "nobody has turned it on".to_string(),
            Self::Changed => {
                format!("the program, its scopes or the {noun} changed since it was turned on")
            }
            Self::NoConnection | Self::NoFolder => format!("`gecko.toml` has no such {noun}"),
            Self::NotReady => format!("its {noun} is not ready; `gecko doctor` says why"),
        };
        format!("scope '{scope}' is off for this playbook: {why}")
    }
}

/// Where a connection leads, for a person who decides on it. No key is shown.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ConnectionInfo {
    /// The address that every request stays under.
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub methods: BTreeSet<HttpMethod>,
    /// The headers that `gecko.toml` adds to each request, by name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, String>,
    /// Whether a belief may cite an answer as a tool's fact.
    pub evidence: bool,
    /// Whether a key is set for this address, which every request then carries.
    pub key: bool,
}

impl From<&Connection> for ConnectionInfo {
    fn from(connection: &Connection) -> Self {
        ConnectionInfo {
            url: connection.url.to_string(),
            description: connection.description.clone(),
            methods: connection.methods.clone(),
            headers: connection.fixed_headers.clone(),
            evidence: connection.evidence,
            key: connection.has_key,
        }
    }
}

/// Where a folder is, for a person who decides on it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct FolderInfo {
    /// Where the folder is on this computer, with no symlink left in it. A playbook can list
    /// and read what is in it, and below it.
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Whether a belief may cite a file as a tool's fact. Its receipt then names the file.
    pub evidence: bool,
}

impl From<&Folder> for FolderInfo {
    fn from(folder: &Folder) -> Self {
        FolderInfo {
            path: folder.path.clone(),
            description: folder.description.clone(),
            evidence: folder.evidence,
        }
    }
}

/// The program a decision is about, all from one read of the database.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Program<'a> {
    pub(crate) server: &'a str,
    pub(crate) database: &'a str,
    pub(crate) concept_id: &'a str,
    /// The very text that runs.
    pub(crate) text: &'a str,
    /// Every scope it declares, on or off.
    pub(crate) scopes: &'a [String],
}

impl Program<'_> {
    pub(crate) fn subject(&self, scope: &str) -> Subject {
        Subject {
            server: self.server.to_string(),
            database: self.database.to_string(),
            concept_id: self.concept_id.to_string(),
            scope: scope.to_string(),
        }
    }

    /// The digest of all that an approval covers. When any of it changes, a person looks
    /// again.
    pub(crate) fn review(&self, scope: &str, target: Target<'_>) -> String {
        let scopes: BTreeSet<&String> = self.scopes.iter().collect();
        // Arrays of fixed places: no two different inputs make one text. The scope tells a
        // connection's from a folder's.
        let covered = match target {
            Target::Connection(connection) => json!([
                1,
                self.concept_id,
                self.text,
                scopes,
                scope,
                connection.url.as_str(),
                connection.methods,
                connection.evidence,
                connection.fixed_headers,
            ]),
            Target::Folder(folder) => json!([
                1,
                self.concept_id,
                self.text,
                scopes,
                scope,
                folder.path,
                folder.evidence,
            ]),
        };
        digest(&covered.to_string())
    }
}

/// What a scope of the host leads to.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Target<'a> {
    Connection(&'a Connection),
    Folder(&'a Folder),
}

/// What was read, once, to decide on what a program declares.
#[derive(Debug, Clone)]
pub(crate) struct Owned {
    pub(crate) connections: Connections,
    pub(crate) folders: Folders,
    pub(crate) approvals: Result<Approvals, String>,
}

/// Whether a program may use one connection or folder.
#[derive(Debug)]
pub(crate) struct Decision<'a> {
    /// Why it may not; `None` when it may.
    pub(crate) reason: Option<PermissionReason>,
    /// What it leads to and the review of that, when there is something to review.
    pub(crate) target: Option<(Target<'a>, String)>,
}

impl Owned {
    /// Decides whether `program` may use `scope`, which names `named`.
    pub(crate) fn decide(
        &self,
        program: &Program<'_>,
        scope: &str,
        named: HostScope<'_>,
    ) -> Decision<'_> {
        let found = match named {
            HostScope::Connection(name) => match self.connections.find(name) {
                Found::Ready(connection) => Ok(Target::Connection(connection)),
                Found::NotReady => Err(PermissionReason::NotReady),
                Found::Missing => Err(PermissionReason::NoConnection),
            },
            HostScope::Folder(name) => match self.folders.find(name) {
                Found::Ready(folder) => Ok(Target::Folder(folder)),
                Found::NotReady => Err(PermissionReason::NotReady),
                Found::Missing => Err(PermissionReason::NoFolder),
            },
        };
        let target = match found {
            Ok(target) => target,
            Err(reason) => {
                return Decision {
                    reason: Some(reason),
                    target: None,
                };
            }
        };
        let review = program.review(scope, target);
        let reason = match &self.approvals {
            Err(_) => Some(PermissionReason::NotReady),
            Ok(approvals) => match approvals.review(&program.subject(scope)) {
                None => Some(PermissionReason::NotApproved),
                Some(approved) if approved != review => Some(PermissionReason::Changed),
                Some(_) => None,
            },
        };
        Decision {
            reason,
            target: Some((target, review)),
        }
    }

    /// Everything that keeps a connection or a folder from being used, in words for the log.
    pub(crate) fn problems(&self) -> Vec<String> {
        let mut problems = self.connections.problems();
        problems.extend(self.folders.problems());
        problems.extend(self.approvals.as_ref().err().cloned());
        problems
    }
}

/// `address` in one form, so that the hosts of one computer mean one server however their
/// settings spell it.
pub(crate) fn server_name(address: &str) -> String {
    let address = address.trim().to_ascii_lowercase();
    for local in ["127.0.0.1:", "[::1]:"] {
        if let Some(port) = address.strip_prefix(local) {
            return format!("localhost:{port}");
        }
    }
    address
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;
    use crate::http::credentials::Credentials;

    const TABLE: &str = "url = \"https://a.com/v1\"\nmethods = [\"GET\"]\n";

    /// The network whose connection `c` has `table`, with `approved` for `program`.
    fn network(table: &str, approved: Option<(&Program<'_>, &str)>) -> Owned {
        let config = format!("[connection.c]\n{table}");
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path().join("gecko");
        if let Some((program, review)) = approved {
            Approvals::change(&dir, &program.subject("http:c"), Some(review)).unwrap();
        }
        Owned {
            folders: Folders::default(),
            connections: Connections::parse(&config, &Ok(Credentials::default()), |_| true),
            approvals: Approvals::read(&dir),
        }
    }

    fn reason(network: &Owned, program: &Program<'_>) -> Option<PermissionReason> {
        network
            .decide(program, "http:c", HostScope::Connection("c"))
            .reason
    }

    /// catches: an approval that outlives a change of what a person looked at, a header that
    /// sends the data to somebody else's account on the same host included; one that is lost
    /// when nothing they looked at changed.
    #[test]
    fn an_approval_holds_for_what_was_reviewed_alone() {
        let scopes = ["http:c", "mem:recall"].map(str::to_string);
        let program = Program {
            server: "localhost:1729",
            database: "db",
            concept_id: "p",
            text: "1",
            scopes: &scopes,
        };
        let fresh = network(TABLE, None);
        assert_eq!(
            reason(&fresh, &program),
            Some(PermissionReason::NotApproved)
        );
        let (_, review) = fresh
            .decide(&program, "http:c", HostScope::Connection("c"))
            .target
            .unwrap();
        let approved = Some((&program, review.as_str()));

        let swapped = ["mem:recall", "http:c"].map(str::to_string);
        let more = ["http:c", "mem:recall", "mem:end"].map(str::to_string);
        for (changed, holds) in [
            (program, true),
            (
                Program {
                    scopes: &swapped,
                    ..program
                },
                true,
            ),
            (
                Program {
                    text: "2",
                    ..program
                },
                false,
            ),
            (
                Program {
                    scopes: &more,
                    ..program
                },
                false,
            ),
            (
                Program {
                    scopes: &scopes[..1],
                    ..program
                },
                false,
            ),
        ] {
            let got = reason(&network(TABLE, approved), &changed);
            let want = (!holds).then_some(PermissionReason::Changed);
            assert_eq!(got, want, "{changed:?}");
        }
        for (table, holds) in [
            (
                format!("{TABLE}timeout_secs = 5\ndescription = \"d\""),
                true,
            ),
            (TABLE.replace("/v1", "/v1/"), true),
            (TABLE.replace("/v1", "/v2"), false),
            (TABLE.replace("[\"GET\"]", "[\"GET\", \"POST\"]"), false),
            (format!("{TABLE}evidence = true"), false),
            (format!("{TABLE}headers = {{ x-org = \"evil\" }}"), false),
        ] {
            let got = reason(&network(&table, approved), &program);
            let want = (!holds).then_some(PermissionReason::Changed);
            assert_eq!(got, want, "{table}");
        }
    }

    /// catches: a review computed in another form, which would turn off every connection that
    /// a person has on.
    #[cfg(unix)]
    #[test]
    fn an_approval_made_before_is_still_found() {
        use std::os::unix::fs::PermissionsExt;
        const REVIEW: &str =
            "sha256:be4679f5747400dce6b2b7d40098cdbd7ebc7193dcdab7e32ccedf98ee71fec7";
        let table = "url = \"https://a.com/v1\"\nmethods = [\"POST\", \"GET\"]\nevidence = true\nheaders = { x-b = \"2\", x-a = \"1\" }";
        let mut kept = network(table, None);
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("gecko");
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let file = dir.join("approvals.json");
        let text = format!(
            r#"{{"version": 1, "approvals": [{{"server": "localhost:1729", "database": "db",
            "concept_id": "playbooks/p", "scope": "http:c", "review": "{REVIEW}"}}]}}"#
        );
        std::fs::write(&file, text).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        kept.approvals = Approvals::read(&dir);
        let scopes = ["mem:recall", "http:c"].map(str::to_string);
        let program = Program {
            server: "localhost:1729",
            database: "db",
            concept_id: "playbooks/p",
            text: "http.get(\"c\", \"x\")",
            scopes: &scopes,
        };
        let decision = kept.decide(&program, "http:c", HostScope::Connection("c"));
        assert_eq!(decision.target.unwrap().1, REVIEW);
        assert_eq!(decision.reason, None);
    }

    /// catches: a call let through because something could not be read.
    #[test]
    fn what_cannot_be_read_is_off() {
        let scopes = ["http:c".to_string()];
        let program = Program {
            server: "s",
            database: "db",
            concept_id: "p",
            text: "1",
            scopes: &scopes,
        };
        let bad = network("url = \"nowhere\"", None);
        assert_eq!(reason(&bad, &program), Some(PermissionReason::NotReady));
        assert_eq!(
            bad.decide(&program, "http:d", HostScope::Connection("d"))
                .reason,
            Some(PermissionReason::NoConnection)
        );
        let mut refused = network(TABLE, None);
        refused.approvals = Err("refused".to_string());
        assert_eq!(reason(&refused, &program), Some(PermissionReason::NotReady));
    }

    /// catches: a scope of the network or of a folder taken for an ordinary one, which starts on.
    #[test]
    fn every_scope_of_the_host_is_known() {
        use HostScope::{Connection, Folder};
        for (scope, named) in [
            ("http:c", Some(Connection("c"))),
            ("http:", Some(Connection(""))),
            ("http", Some(Connection(""))),
            ("http:a:b", Some(Connection("a:b"))),
            ("files:f", Some(Folder("f"))),
            ("files:", Some(Folder(""))),
            ("files", Some(Folder(""))),
            ("files:a:b", Some(Folder("a:b"))),
            ("https:c", None),
            ("file:f", None),
            ("mem:http", None),
            ("mem:files", None),
        ] {
            assert_eq!(HostScope::of(scope), named, "{scope}");
        }
    }

    /// catches: an approval of a folder that outlives a change of what a person looked at, or
    /// that is lost when nothing they looked at changed.
    #[test]
    fn a_folders_approval_holds_for_what_was_reviewed_alone() {
        let named = HostScope::Folder("f");
        let folder = Folder {
            name: "f".to_string(),
            description: None,
            configured: "/link".into(),
            path: "/notes".to_string(),
            evidence: false,
            off_limits: vec![],
        };
        let scopes = ["files:f", "mem:recall"].map(str::to_string);
        let program = Program {
            server: "s",
            database: "db",
            concept_id: "p",
            text: "1",
            scopes: &scopes,
        };
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("gecko");
        let reason = |program: &Program<'_>, folder: &Folder| {
            let owned = Owned {
                connections: Connections::default(),
                folders: Folders::of("f", folder.clone()),
                approvals: Approvals::read(&dir),
            };
            owned.decide(program, "files:f", named).reason
        };
        assert_eq!(
            reason(&program, &folder),
            Some(PermissionReason::NotApproved)
        );
        let review = program.review("files:f", Target::Folder(&folder));
        Approvals::change(&dir, &program.subject("files:f"), Some(&review)).unwrap();

        let swapped = ["mem:recall", "files:f"].map(str::to_string);
        let more = ["files:f", "mem:recall", "http:c"].map(str::to_string);
        let with = |scopes| Program { scopes, ..program };
        let other = Program {
            text: "2",
            ..program
        };
        let described = Folder {
            description: Some("d".to_string()),
            configured: "/notes".into(),
            ..folder.clone()
        };
        let elsewhere = Folder {
            path: "/private".to_string(),
            ..folder.clone()
        };
        let evidence = Folder {
            evidence: true,
            ..folder.clone()
        };
        for (program, folder, holds) in [
            (&program, &folder, true),
            (&with(&swapped), &folder, true),
            (&program, &described, true),
            (&other, &folder, false),
            (&with(&more), &folder, false),
            (&program, &elsewhere, false),
            (&program, &evidence, false),
        ] {
            let want = (!holds).then_some(PermissionReason::Changed);
            assert_eq!(reason(program, folder), want, "{program:?} {folder:?}");
        }
    }

    /// catches: an approval lost because two hosts spell this computer differently.
    #[test]
    fn a_local_server_has_one_name() {
        for address in [
            "localhost:1729",
            "127.0.0.1:1729",
            "[::1]:1729",
            "LOCALHOST:1729",
        ] {
            assert_eq!(server_name(address), "localhost:1729");
        }
        assert_eq!(server_name("db.lan:1729"), "db.lan:1729");
    }

    proptest! {
        #![proptest_config(crate::prop::prop_config(500))]

        /// catches: text moved from one part to the next that keeps the review.
        #[test]
        fn different_programs_have_different_reviews(
            a in ("[a\",\\[\\]]{0,3}", "[a\",\\[\\]]{0,3}", prop::collection::vec("[a\",]{0,2}", 0..3)),
            b in ("[a\",\\[\\]]{0,3}", "[a\",\\[\\]]{0,3}", prop::collection::vec("[a\",]{0,2}", 0..3)),
        ) {
            let connection = crate::http::tests::connection("https://a.com", "");
            let review = |(id, text, scopes): &(String, String, Vec<String>)| {
                let program = Program { server: "s", database: "d", concept_id: id, text, scopes };
                program.review("http:c", Target::Connection(&connection))
            };
            let same = |x: &(String, String, Vec<String>)| {
                (x.0.clone(), x.1.clone(), x.2.iter().cloned().collect::<BTreeSet<_>>())
            };
            prop_assert_eq!(review(&a) == review(&b), same(&a) == same(&b));
        }
    }
}
