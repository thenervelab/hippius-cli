//! Headless dual-signature wallet sign-in (`hippius auth wallet`): optional 12-word BIP-39
//! generation (`--generate`) into a mode-`0600` private file, BIP-44 (`m/44'/60'/0'/0/0`) EIP-191
//! and raw Substrate `sr25519` challenge-response against `POST /api/auth/mnemonic/` and
//! `POST /api/auth/verify/`, and non-secret profile token storage.

use std::path::Path;

use hippius::routes::{self, auth};
use hippius::{
    Client, ConfigFile, Error, PhraseFile, Request, Response, Result, SecretValue, SideEffects,
    Source, Token, TokenMetadata, WalletKey, phrase, view_of, without_field,
};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::{Login, Waited};
use crate::cli::WalletArgs;
use crate::commands::files::{NewFileError, write_new};
use crate::commands::{self, Input, Printed, object};
use crate::context::{Confirmed, Context, DryRun, Question, Write, WritePlan};

const FLAG: &str = "--phrase-file";
const GENERATED_EVM_PLACEHOLDER: &str =
    "<the Ethereum address of the wallet key hippius generates>";
const GENERATED_SS58_PLACEHOLDER: &str = "<the SS58 address of the wallet key hippius generates>";

/// The wallet key a sign-in uses: one read from the phrase file, or one generated into it.
enum Wallet {
    Existing(Box<WalletKey>),
    Generate(PhraseFile),
}

/// Runs `hippius auth wallet`.
pub(super) fn login_wallet(ctx: &Context<'_>, args: &WalletArgs) -> Result<Printed> {
    if args.generate && args.phrase_file == Path::new("-") {
        return Err(Error::usage(
            "`--generate` writes the new 12-word wallet phrase to a private file, so \
             `--phrase-file` cannot be `-`",
            "pass `--phrase-file <path>`, such as `--phrase-file ~/.config/hippius/wallet.key`",
        ));
    }
    let wallet = if args.generate {
        let input = Input {
            path: &args.phrase_file,
            flag: FLAG,
            what: "wallet phrase",
        };
        input.check_not_secret_store()?;
        Wallet::Generate(PhraseFile::check(&args.phrase_file, FLAG)?)
    } else {
        Wallet::Existing(Box::new(load_wallet_key(&args.phrase_file)?))
    };
    let overwrites_phrase = matches!(&wallet, Wallet::Generate(file) if file.holds_phrase());

    let login = Login::new(ctx, None)?;
    let replaces = login.config.has_non_empty_token(&login.profile);
    let client = Client::unauthenticated(&login.target, ctx.request_timeout())?;
    let (shown_evm, shown_ss58) = match &wallet {
        Wallet::Existing(key) => (key.evm_address(), key.ss58_address()),
        Wallet::Generate(_) => (GENERATED_EVM_PLACEHOLDER, GENERATED_SS58_PLACEHOLDER),
    };
    let draft_challenge =
        Request::to(&routes::auth::WALLET_CHALLENGE, []).json(&routes::auth::WalletChallengeBody {
            address: shown_evm,
            substrate_address: shown_ss58,
        });
    let draft_verify =
        Request::to(&routes::auth::WALLET_VERIFY, []).json(&routes::auth::WalletVerifyBody {
            address: shown_evm,
            substrate_address: shown_ss58,
            challenge: "<the challenge the mnemonic endpoint returns>",
            signature: "<the wallet's EIP-191 secp256k1 signature of the challenge message>",
            substrate_signature: "<the wallet's sr25519 signature of the challenge message>",
        });
    let confirmed =
        match ctx.check_write(&client, &WritePlan::new(&[&draft_challenge], &draft_verify))? {
            Write::DryRun(dry) => {
                return finish_dry_run_wallet(
                    &login,
                    args,
                    (shown_evm, shown_ss58, replaces, overwrites_phrase),
                    dry,
                );
            }
            Write::Checked(checked) => ctx.unasked(checked),
        };

    let msg = "sign in with the wallet key and store the token for";
    let why = "the token is then sent there and nowhere else";
    ctx.confirm_origin(&login.target, msg, why)?;
    if overwrites_phrase {
        confirm_phrase_overwrite(ctx, &args.phrase_file)?;
    }
    if replaces {
        login.confirm_replace(ctx, "a different one")?;
    }
    ConfigFile::check_writable(&login.path)?;

    let key = match wallet {
        Wallet::Existing(key) => *key,
        Wallet::Generate(file) => {
            let generated = generate_and_persist_key(&args.phrase_file, &file)?;
            ctx.mark_written();
            generated
        }
    };
    let evm = key.evm_address().to_owned();
    let ss58 = key.ss58_address().to_owned();
    let verified = exchange_wallet_challenge(ctx, &client, &confirmed, key, (&evm, &ss58))
        .map_err(|err| promote_after_write(ctx, err))?;
    ctx.mark_written();
    store_verified_wallet_token(ctx, &login, args, (&evm, &ss58), &verified)
        .map_err(|err| promote_after_write(ctx, err))
}

fn confirm_phrase_overwrite(ctx: &Context<'_>, path: &Path) -> Result<()> {
    let input = Input {
        path,
        flag: FLAG,
        what: "wallet phrase",
    };
    ctx.confirm(Question {
        action: &format!(
            "overwrite the existing wallet phrase in {} with a newly generated 12-word phrase",
            input.name()
        ),
        consequence: Some(
            "the previous wallet phrase in that file is replaced for good and cannot be recovered \
             unless backed up elsewhere",
        ),
    })
}

fn promote_after_write(ctx: &Context<'_>, err: Error) -> Error {
    match ctx.side_effects() {
        SideEffects::Partial => err.not_retryable().with_side_effects(SideEffects::Partial),
        SideEffects::None => err,
    }
}

fn load_wallet_key(path: &Path) -> Result<WalletKey> {
    let source = Source::File {
        flag: FLAG,
        path: path.to_path_buf(),
    };
    let input = Input {
        path,
        flag: FLAG,
        what: "wallet phrase",
    };
    let words: Zeroizing<String> = if path == Path::new("-") {
        input.read_secret()?
    } else {
        input.check_not_secret_store()?;
        hippius::read_phrase_file(path, FLAG)?
    };
    WalletKey::from_phrase(&words, &source)
}

fn generate_and_persist_key(path: &Path, file: &PhraseFile) -> Result<WalletKey> {
    let words = hippius::generate_phrase()?;
    let source = Source::File {
        flag: FLAG,
        path: path.to_path_buf(),
    };
    let key = WalletKey::from_phrase(&words, &source)?;
    file.write(&words)?;
    drop(words);
    Ok(key)
}

struct VerifiedWallet {
    token: Token,
    user_id: Option<u64>,
    username: Option<String>,
    is_new: bool,
}

fn exchange_wallet_challenge(
    ctx: &Context<'_>,
    client: &Client,
    confirmed: &Confirmed,
    key: WalletKey,
    (evm, ss58): (&str, &str),
) -> Result<VerifiedWallet> {
    let challenge_req = Request::to(&auth::WALLET_CHALLENGE, [])
        .json(&auth::WalletChallengeBody {
            address: evm,
            substrate_address: ss58,
        })
        .about(format!(
            "request a wallet sign-in challenge for {}",
            phrase::quote(ss58)
        ))
        .exchanges_credential();
    let challenge_doc = ctx.send(client, &challenge_req)?.document()?;
    let auth::WalletChallengeAnswer {
        challenge: Some(challenge),
        message: Some(message),
        ..
    } = view_of(&challenge_doc)
    else {
        return Err(commands::unreadable("request a wallet sign-in challenge"));
    };
    let signatures = key.sign_wallet_login(&message, &challenge, client.origin_str())?;
    drop(key);

    let verify_req = Request::to(&auth::WALLET_VERIFY, [])
        .json(&auth::WalletVerifyBody {
            address: evm,
            substrate_address: ss58,
            challenge: &challenge,
            signature: &signatures.signature,
            substrate_signature: &signatures.substrate_signature,
        })
        .about(format!(
            "verify the wallet sign-in signature for {}",
            phrase::quote(ss58)
        ));
    drop(signatures);
    let verify_resp = ctx
        .send_confirmed(client, &verify_req, confirmed)
        .map_err(scrub_verify_error)?;
    let secret_doc = SecretValue::new(verify_resp.document().map_err(scrub_verify_error)?);
    let parsed: auth::WalletVerifyAnswer = view_of(secret_doc.as_value());
    if let Some(returned_ss58) = parsed.substrate_address.as_deref()
        && returned_ss58 != ss58
    {
        return Err(refuse_verify_response(
            &verify_resp,
            parsed.token.as_deref().map(String::as_str),
            "the API verified a different Substrate address",
        ));
    }
    let Some(raw_token) = parsed.token else {
        return Err(scrub_verify_error(
            commands::unreadable("verify the wallet sign-in signature")
                .with_side_effects(SideEffects::Partial),
        ));
    };
    let token = Token::new(&raw_token, &Source::Default).map_err(|_| {
        refuse_verify_response(
            &verify_resp,
            Some(raw_token.as_str()),
            "the API returned a malformed token",
        )
    })?;
    Ok(VerifiedWallet {
        token,
        user_id: parsed.user_id,
        username: parsed.username,
        is_new: parsed.is_new.unwrap_or(false),
    })
}

fn collect_token_strings(val: &Value, out: &mut Vec<Zeroizing<String>>) {
    match val {
        Value::Object(fields) => {
            for (k, v) in fields {
                if k == "token"
                    && let Some(s) = v.as_str()
                    && !s.is_empty()
                {
                    out.push(Zeroizing::new(s.to_owned()));
                } else {
                    collect_token_strings(v, out);
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_token_strings(item, out);
            }
        }
        _ => {}
    }
}

fn scrub_verify_error(mut err: Error) -> Error {
    let mut tokens: Vec<Zeroizing<String>> = Vec::new();
    if let Some(details) = err.details() {
        collect_token_strings(details, &mut tokens);
    }
    if !tokens.is_empty() {
        let refs: Vec<&str> = tokens.iter().map(|s| s.as_str()).collect();
        let redactions = hippius::redactions(refs);
        err = err.redacted_all(&redactions);
    }
    err.with_details_kept(|details| Some(without_field(details, "token")))
}

fn refuse_verify_response(verify_resp: &Response, maybe_token: Option<&str>, why: &str) -> Error {
    let scrubbed = scrub_verify_error(verify_resp.refused(why));
    match maybe_token.filter(|tok| !tok.is_empty()) {
        Some(tok) => scrubbed.redacted_all(&hippius::redactions([tok])),
        None => scrubbed,
    }
}

fn store_verified_wallet_token(
    ctx: &Context<'_>,
    login: &Login,
    args: &WalletArgs,
    (evm, ss58): (&str, &str),
    verified: &VerifiedWallet,
) -> Result<Printed> {
    let meta = TokenMetadata::default();
    let mut doc = login.store_with_metadata(ctx, &verified.token, &meta, Waited::SignIn)?;
    if let Some(token_path) = args.token_file.as_deref() {
        write_new(token_path, verified.token.expose().as_bytes()).map_err(|err| {
            let detail = match err {
                NewFileError::Create(msg) | NewFileError::Write(msg) => msg,
            };
            Error::internal(format!(
                "{detail}; the token was stored in the profile `{}`",
                login.profile
            ))
            .with_side_effects(SideEffects::Partial)
        })?;
    }
    let phrase_file = if args.phrase_file == Path::new("-") {
        Value::Null
    } else {
        Value::from(args.phrase_file.display().to_string())
    };
    let fields = doc.as_object_mut().expect("login document is an object");
    fields.extend(object([
        ("evm_address", evm.into()),
        ("ss58_address", ss58.into()),
        ("user_id", json!(verified.user_id)),
        ("username", json!(verified.username)),
        ("is_new", verified.is_new.into()),
        ("generated", args.generate.into()),
        ("phrase_file", phrase_file),
        ("stored", true.into()),
    ]));
    if let Some(token_path) = args.token_file.as_deref() {
        fields.insert(
            "token_file".to_owned(),
            token_path.display().to_string().into(),
        );
    }
    if login.overrides.token.is_some() {
        ctx.warning(super::ENV_TOKEN_WINS_WARNING);
    } else if let Some(command) = ctx.next_command("billing free-tier") {
        ctx.note(&format!(
            "signed in as `{ss58}` and stored the token; run `{command}` to inspect free-tier \
             allowances"
        ));
    }
    Ok(Printed::Document(doc))
}

fn finish_dry_run_wallet(
    login: &Login,
    args: &WalletArgs,
    (shown_evm, shown_ss58, replaces, overwrites_phrase): (&str, &str, bool, bool),
    dry: DryRun,
) -> Result<Printed> {
    let phrase_file = if args.phrase_file == Path::new("-") {
        Value::Null
    } else {
        Value::from(args.phrase_file.display().to_string())
    };
    let mut extra = login.dry_run(&super::placeholder_token(), replaces)?;
    extra.extend(object([
        ("evm_address", shown_evm.into()),
        ("ss58_address", shown_ss58.into()),
        ("generated", args.generate.into()),
        ("overwrites_phrase", overwrites_phrase.into()),
        ("phrase_file", phrase_file),
    ]));
    if let Some(token_path) = args.token_file.as_deref() {
        extra.insert(
            "token_file".to_owned(),
            token_path.display().to_string().into(),
        );
    }
    Ok(Printed::from(dry.with_fields(extra)))
}
