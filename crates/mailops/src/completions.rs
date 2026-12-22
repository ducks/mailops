use super::Cli;
use clap::{CommandFactory, ValueEnum};
use clap_complete::{generate, shells};
use clap_complete_nushell::Nushell;

#[derive(Clone, Copy, ValueEnum)]
pub enum Target {
    Bash,
    Fish,
    Zsh,
    #[value(name = "powershell")]
    PowerShell,
    #[value(alias = "nu")]
    Nushell,
}
pub fn script(shell: Target) -> String {
    let mut cmd = Cli::command();
    let mut out = Vec::new();
    match shell {
        Target::Bash => generate(shells::Bash, &mut cmd, "mailops", &mut out),
        Target::Fish => generate(shells::Fish, &mut cmd, "mailops", &mut out),
        Target::Zsh => generate(shells::Zsh, &mut cmd, "mailops", &mut out),
        Target::PowerShell => generate(shells::PowerShell, &mut cmd, "mailops", &mut out),
        Target::Nushell => generate(Nushell, &mut cmd, "mailops", &mut out),
    }
    String::from_utf8(out).expect("completion generators emit UTF-8")
}
