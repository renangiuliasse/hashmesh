use std::process::Command;

use lib::client::gpg::{
    ARMOR_START, Choice, available, decrypt, encrypt, parse_keys, public_keys, secret_keys, signer,
    unescape,
};

const LISTING: &str = "\
tru::1:1700000000:0:3:1:5
sec:u:255:22:AAAA1111BBBB2222:1700000000:::u:::scESC:::+:::23::0:
fpr:::::::::AAAA1111BBBB2222CCCC3333DDDD4444EEEE5555:
uid:u::::1700000000::HASH::Alice Example <alice@example.org>::::::::::0:
ssb:u:255:18:FFFF:1700000000::::::e:::+:::23:
sec:e:255:22:DEAD:1600000000:1650000000::u:::scESC:::+:::23::0:
fpr:::::::::DEAD0000DEAD0000DEAD0000DEAD0000DEAD0000:
uid:e::::1600000000::HASH::Expired Key <old@example.org>::::::::::0:
ssb:e:255:18:BEEF:1600000000:1650000000:::::e:::+:::23:
sec:u:255:22:5151:1700000000:::u:::sc:::+:::23::0:
fpr:::::::::51515151515151515151515151515151515151AA:
uid:u::::1700000000::HASH::Sign Only <sign@example.org>::::::::::0:
";

#[test]
fn listing_keeps_usable_keys_that_can_encrypt() {
    let keys = parse_keys(LISTING, "sec");
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0].uid, "Alice Example <alice@example.org>");
    assert_eq!(
        keys[0].fingerprint,
        "AAAA1111BBBB2222CCCC3333DDDD4444EEEE5555"
    );
    assert_eq!(keys[0].short(), "CCCC3333DDDD4444EEEE5555"[8..].to_string());
}

#[test]
fn escaped_uids_are_decoded() {
    assert_eq!(unescape("Andr\\xc3\\xa9 <a@b.c>"), "André <a@b.c>");
}

#[test]
fn status_lines_tell_who_signed() {
    let good = "[GNUPG:] NEWSIG\n[GNUPG:] GOODSIG AAAA Alice <a@b.c>\n[GNUPG:] DECRYPTION_OKAY\n";
    assert_eq!(signer(good).as_deref(), Some("Alice <a@b.c>"));
    assert_eq!(
        signer("[GNUPG:] BADSIG AAAA Mallory\n").as_deref(),
        Some("BAD signature")
    );
    assert_eq!(
        signer("[GNUPG:] ERRSIG AAAA\n[GNUPG:] NO_PUBKEY AAAA\n").as_deref(),
        Some("unknown signer")
    );
    assert_eq!(signer("[GNUPG:] DECRYPTION_OKAY\n"), None);
}

/// Round trip with a key made in a throwaway home, never the real keyring.
#[test]
fn encrypts_signs_and_decrypts_with_a_throwaway_keyring() {
    if !available() {
        return;
    }
    let home = std::env::temp_dir().join(format!("hashmesh-gpg-test-{}", std::process::id()));
    std::fs::create_dir_all(&home).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    // this must stay the only test in the crate that touches GNUPGHOME: it points at a throwaway directory
    unsafe { std::env::set_var("GNUPGHOME", &home) };

    let made = Command::new("gpg")
        .args([
            "--batch",
            "--no-tty",
            "--passphrase",
            "",
            "--quick-generate-key",
            "Test <t@example.org>",
            "default",
            "default",
            "never",
        ])
        .output()
        .unwrap();
    assert!(
        made.status.success(),
        "{}",
        String::from_utf8_lossy(&made.stderr)
    );

    let secret = secret_keys().unwrap();
    let public = public_keys().unwrap();
    assert_eq!(secret.len(), 1, "{secret:?}");
    assert_eq!(public.len(), 1);
    let choice = Choice {
        my: secret[0].clone(),
        to: public[0].clone(),
    };

    let sealed = encrypt(&choice, "hello\nwrapped world").unwrap();
    assert!(sealed.starts_with(ARMOR_START));
    let (plain, who) = decrypt(&sealed).unwrap();
    assert_eq!(plain, "hello\nwrapped world");
    assert!(who.unwrap().contains("Test"));
    assert!(decrypt("-----BEGIN PGP MESSAGE-----\nnonsense\n-----END PGP MESSAGE-----\n").is_err());

    let _ = Command::new("gpgconf")
        .args(["--kill", "gpg-agent"])
        .output();
    let _ = std::fs::remove_dir_all(&home);
}
