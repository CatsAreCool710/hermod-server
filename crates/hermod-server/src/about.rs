//! What the server says about itself beyond its name and description
//! (server settings): its languages, location, a contact, the Owners'
//! terms and privacy policy, and whether to publish the servers it blocks
//! and its numbers. Kept as one setting in the database, set with
//! `hermod-server setup` and on the admin page.
//!
//! [`published`] makes the [`hermod_proto::about::About`] the discovery
//! document and the about page show.

use hermod_proto::about::{self, About, Blocked, Contact, Numbers, Pages};
use serde::{Deserialize, Serialize};

use crate::config::FederationSection;
use crate::{Config, Db};

pub(crate) const KEY: &str = "about";

/// Longest terms or privacy policy, in characters.
pub const MAX_POLICY: usize = 20_000;

/// What the Owners said about the server.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Info {
    /// ISO 639-1 codes, in order.
    #[serde(default)]
    pub languages: Vec<String>,
    #[serde(default)]
    pub location: Option<String>,
    #[serde(default)]
    pub contact_email: Option<String>,
    /// The name of a staff account here people can message.
    #[serde(default)]
    pub contact_account: Option<String>,
    /// The Owners' terms of service, plain text.
    #[serde(default)]
    pub terms: Option<String>,
    /// The Owners' privacy policy, plain text.
    #[serde(default)]
    pub privacy_policy: Option<String>,
    /// Publish the servers this one blocks, and why. Off by default.
    #[serde(default)]
    pub publish_blocked: bool,
    /// Publish how many accounts there are and how many were active in
    /// the last 30 days. Off by default.
    #[serde(default)]
    pub publish_numbers: bool,
}

/// Terms or a privacy policy as written: trimmed, none when empty.
pub fn policy(text: &str, what: &str) -> Result<Option<String>, String> {
    let text = text.trim().replace("\r\n", "\n");
    if text.is_empty() {
        return Ok(None);
    }
    if text.chars().count() > MAX_POLICY {
        return Err(format!("the {what} can be at most {MAX_POLICY} characters"));
    }
    if text
        .chars()
        .any(|c| c.is_control() && c != '\n' && c != '\t')
    {
        return Err(format!("the {what} cannot hold control characters"));
    }
    Ok(Some(text))
}

impl Info {
    /// Whether every field is within bounds; if not, which is not.
    pub fn check(&self) -> Result<(), String> {
        let about = About {
            languages: self.languages.clone(),
            location: self.location.clone(),
            contact: Contact {
                email: self.contact_email.clone(),
                account: None,
            },
            ..About::default()
        };
        about.check()?;
        for (text, what) in [
            (&self.terms, "terms"),
            (&self.privacy_policy, "privacy policy"),
        ] {
            if let Some(t) = text
                && policy(t, what)?.as_ref() != Some(t)
            {
                return Err(format!("the {what} is trimmed text"));
            }
        }
        Ok(())
    }
}

/// What the Owners said, or nothing yet.
pub async fn load(db: &Db) -> anyhow::Result<Info> {
    Ok(match db.setting(KEY).await? {
        Some(v) => serde_json::from_str(&v).unwrap_or_else(|e| {
            tracing::warn!("the server information in the database could not be read: {e}");
            Info::default()
        }),
        None => Info::default(),
    })
}

/// Keeps `info`, if it is within bounds and its contact account is a
/// staff account here.
pub async fn save(db: &Db, info: &Info) -> anyhow::Result<Result<(), String>> {
    if let Err(e) = info.check() {
        return Ok(Err(e));
    }
    if let Some(name) = &info.contact_account {
        match db.find_user(name).await? {
            Some(a) if a.role.is_some() => {}
            Some(_) => {
                return Ok(Err(format!(
                    "{name} is not on the server's staff. The contact account must be a Moderator, Admin or Owner."
                )));
            }
            None => return Ok(Err(format!("There is no account named {name}."))),
        }
    }
    db.set_setting(KEY, &serde_json::to_string(info)?).await?;
    Ok(Ok(()))
}

/// The servers this one blocks: the config's, the block file's and the
/// command line's, each once, with the reason the command line gave.
pub async fn blocked(db: &Db, section: &FederationSection) -> anyhow::Result<Vec<Blocked>> {
    let mut list: Vec<Blocked> = db
        .blocked_with_reasons()
        .await?
        .into_iter()
        .map(|(domain, reason)| Blocked { domain, reason })
        .collect();
    let mut more: Vec<String> = section.block.clone();
    if let Some(file) = &section.block_file
        && let Ok(domains) = crate::federation::read_block_file(file)
    {
        more.extend(domains);
    }
    for domain in more {
        if !list.iter().any(|b| b.domain == domain) {
            list.push(Blocked {
                domain,
                reason: None,
            });
        }
    }
    list.sort_by(|a, b| a.domain.cmp(&b.domain));
    Ok(list)
}

/// What the server publishes about itself: in its discovery document and
/// on its about page. `web` is the web pages' base address, when there
/// are web pages.
pub async fn published(
    db: &Db,
    config: &Config,
    description: Option<String>,
    web: Option<&str>,
) -> anyhow::Result<About> {
    let info = load(db).await?;
    let blocked = if info.publish_blocked && config.federation.enabled {
        Some(blocked(db, &config.federation).await?)
    } else {
        None
    };
    let numbers = if info.publish_numbers {
        let (accounts, active_month) = db.account_numbers().await?;
        Some(Numbers {
            accounts,
            active_month,
        })
    } else {
        None
    };
    let page = |path: &str| web.map(|base| format!("{base}{path}"));
    Ok(About {
        description,
        languages: info.languages,
        location: info.location,
        contact: Contact {
            email: info.contact_email,
            account: info
                .contact_account
                .map(|name| format!("{name}@{}", config.domain)),
        },
        pages: Pages {
            about: page("/about"),
            can_see: page("/about/privacy"),
            terms: info.terms.and_then(|_| page("/about/terms")),
            privacy_policy: info
                .privacy_policy
                .and_then(|_| page("/about/privacy-policy")),
        },
        blocked,
        numbers,
    })
}

/// Languages typed as codes or names, separated by commas.
pub fn languages(typed: &str) -> Result<Vec<String>, String> {
    about::languages(typed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn the_blocked_list_and_numbers_are_off_by_default() {
        let db = Db::open_in_memory().await.unwrap();
        let mut config = Config {
            domain: "example.org".into(),
            ..Config::default()
        };
        config.federation.enabled = true;
        config.federation.block = vec!["bad.example".into()];
        let about = published(&db, &config, None, Some("https://example.org"))
            .await
            .unwrap();
        assert_eq!(about.blocked, None);
        assert_eq!(about.numbers, None);
        let json = serde_json::to_value(&about).unwrap();
        assert!(json.get("blocked").is_none() && json.get("numbers").is_none());

        db.set_federation_policy("spam.example", true)
            .await
            .unwrap();
        db.set_block_reason("spam.example", Some("Spam"))
            .await
            .unwrap();
        let info = Info {
            publish_blocked: true,
            publish_numbers: true,
            ..Info::default()
        };
        save(&db, &info).await.unwrap().unwrap();
        let about = published(&db, &config, None, None).await.unwrap();
        assert_eq!(
            about.blocked.unwrap(),
            vec![
                Blocked {
                    domain: "bad.example".into(),
                    reason: None
                },
                Blocked {
                    domain: "spam.example".into(),
                    reason: Some("Spam".into())
                },
            ]
        );
        assert_eq!(
            about.numbers,
            Some(Numbers {
                accounts: 0,
                active_month: 0
            })
        );
    }

    #[tokio::test]
    async fn the_contact_account_must_be_staff() {
        let db = Db::open_in_memory().await.unwrap();
        let info = Info {
            contact_account: Some("ana".into()),
            ..Info::default()
        };
        assert!(save(&db, &info).await.unwrap().is_err());
        let info = Info {
            contact_email: Some("not an address".into()),
            ..Info::default()
        };
        assert!(save(&db, &info).await.unwrap().is_err());
    }

    #[test]
    fn policies_are_trimmed_text() {
        assert_eq!(policy("  \n ", "terms").unwrap(), None);
        assert_eq!(
            policy(" Be kind.\r\nNo spam. ", "terms")
                .unwrap()
                .as_deref(),
            Some("Be kind.\nNo spam.")
        );
        assert!(policy(&"a".repeat(MAX_POLICY + 1), "terms").is_err());
    }
}
