function __nax_archives
    set -l pattern '\.(?:nax|tar|tar\.[^/]+|tgz|tbz2|txz|tzst|zip|7z)$|/$'
    if test "$argv[1]" = native
        set pattern '\.nax$|/$'
    end
    __fish_complete_suffix .nax | string match -r -g -- "^(.*(?:$pattern))"
end
function __nax_needs_command
    set -l words (commandline -opc)
    test (count $words) -eq 1; or begin
        test (count $words) -eq 2; and test "$words[2]" = help
    end
end
complete -c nax -f
for pair in 'c Create' 'd Extract' 'l List' 't Verify' 'a Append' 'rm Remove' 'info Inspect' 'compact Compact' 'cat Read' 'probe Identify' 'peek Preview' 'grep Search' 'diff Compare' 'capabilities Capabilities' 'passwd Rekey' 'completion Completions'
    set -l parts (string split ' ' $pair)
    complete -c nax -n __nax_needs_command -a $parts[1] -d $parts[2]
end
complete -c nax -n __fish_use_subcommand -a help -d 'Show command help'
complete -c nax -n '__fish_seen_subcommand_from completion' -a 'bash zsh fish'
complete -c nax -n '__fish_seen_subcommand_from c create compress a append probe' -F
complete -c nax -n '__fish_seen_subcommand_from d x extract decompress l ls list' -a '(__nax_archives all)'
complete -c nax -n '__fish_seen_subcommand_from t verify test info rm remove passwd compact cat peek grep diff' -a '(__nax_archives native)'
complete -c nax -s h -l help
complete -c nax -l help-all
complete -c nax -n 'not __fish_seen_subcommand_from probe' -l password -x
complete -c nax -l no-input
set -l create '__fish_seen_subcommand_from c compress create'
set -l pack "$create a append"
set -l extract '__fish_seen_subcommand_from d x decompress extract'
complete -c nax -n "$create" -s o -l output -r -F
complete -c nax -n "$create" -s f -l force
complete -c nax -n "$create" -s e -l encrypt
complete -c nax -n "$create" -l plaintext-index
complete -c nax -n "$create" -l force-format
complete -c nax -n "$pack" -s l -l level -x -a '(seq 0 22)'
complete -c nax -n "$pack" -l page-size -x
complete -c nax -n "$pack" -l strip-components -x
for opt in git-ignore keep-parents no-smart-group no-dedup
    complete -c nax -n "$pack" -l $opt
end
complete -c nax -n "$extract" -s o -l output -x -a '(__fish_complete_directories)'
complete -c nax -n "$extract" -s p -l preserve-permissions
complete -c nax -n "$extract" -l no-smart-dir
set -l files "$pack d x decompress extract"
complete -c nax -n "$files" -s C -l chdir -x -a '(__fish_complete_directories)'
complete -c nax -n "$files" -s P -l absolute-paths
complete -c nax -n "$files" -l no-xattrs
complete -c nax -n "$files t test verify" -s j -l threads -x
complete -c nax -n "$files t test verify rm remove compact passwd" -s q -l quiet
complete -c nax -n '__fish_seen_subcommand_from passwd rekey' -l new-password -x
complete -c nax -n '__fish_seen_subcommand_from l ls list' -s v -l long
complete -c nax -n '__fish_seen_subcommand_from l ls list' -l tree
complete -c nax -n 'not __fish_seen_subcommand_from cat' -l json
complete -c nax -n 'not __fish_seen_subcommand_from probe' -l password-stdin
complete -c nax -n "$files rm remove" -l dry-run
complete -c nax -n "$create d x decompress extract" -l no-clobber
complete -c nax -n '__fish_seen_subcommand_from l ls list probe' -l jsonl
complete -c nax -n '__fish_seen_subcommand_from l ls list peek grep' -l limit -x
complete -c nax -n '__fish_seen_subcommand_from peek grep' -l budget -x -a '4K 8K 16K 64K'
complete -c nax -n '__fish_seen_subcommand_from l ls list peek' -l offset -x
complete -c nax -n '__fish_seen_subcommand_from peek' -l tail
complete -c nax -n '__fish_seen_subcommand_from diff' -a '(__fish_complete_directories)'
