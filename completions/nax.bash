_nax() {
    local cmd=${COMP_WORDS[1]} cur=${COMP_WORDS[COMP_CWORD]} prev=${COMP_WORDS[COMP_CWORD-1]}
    local words="" opts="--help --help-all --password --password-stdin --no-input" kind=file item
    local pack="--chdir --git-ignore --level --threads --quiet --no-smart-group --no-dedup --no-xattrs --keep-parents --strip-components --absolute-paths --page-size"
    local commands="c d l t a rm info compact passwd cat probe peek grep diff capabilities completion"
    if (( COMP_CWORD == 1 )); then
        words="$commands help --help --version"
    elif [[ $cmd == help ]]; then
        words="--json"
        (( COMP_CWORD == 2 )) && words="$commands $words"
    elif [[ $cmd == completion ]]; then
        words="bash zsh fish"
    else
        [[ $cmd == cat ]] || opts="$opts --json"
        case $cmd in
            c|create|compress) opts="$opts $pack --dry-run --no-clobber --output --force --force-format --encrypt --plaintext-index" ;;
            d|x|extract|decompress) opts="$opts --dry-run --no-clobber --chdir --threads --quiet --no-xattrs --no-smart-dir --preserve-permissions --absolute-paths"; kind=archive ;;
            l|ls|list) opts="$opts --tree --jsonl --limit --offset --long"; kind=archive ;;
            a|append) opts="$opts $pack --dry-run"; (( COMP_CWORD == 2 )) && kind=nax ;;
            rm|remove) opts="$opts --dry-run --quiet"; kind=nax ;;
            diff) kind=nax; (( COMP_CWORD > 2 )) && kind=directory ;;
            cat|info) kind=nax ;;
            probe) opts="--help --json --jsonl" ;;
            peek) opts="$opts --limit --offset --tail --budget"; kind=nax ;;
            grep) opts="$opts --limit --budget"; kind=nax ;;
            capabilities) opts="--help --json" ;;
            t|test|verify) opts="$opts --quiet --threads"; kind=nax ;;
            passwd|rekey) opts="$opts --new-password --quiet"; kind=nax ;;
            *) opts="$opts --quiet"; kind=nax ;;
        esac
        case $prev in
            -C|--chdir) kind=directory ;;
            -o|--out|--output) case $cmd in d|x|extract|decompress) kind=directory ;; *) kind=file ;; esac ;;
            -l|--level) words="0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22" ;;
            --budget) words="4K 8K 16K 64K" ;;
            *) [[ $cur == -* ]] && words=$opts ;;
        esac
    fi
    COMPREPLY=()
    if [[ $words ]]; then
        COMPREPLY=( $(compgen -W "$words" -- "$cur") )
        return
    fi
    while IFS= read -r item; do
        if [[ ! -d $item ]]; then
            case $kind in
                directory) continue ;;
                archive) case $item in *.nax|*.tar|*.tar.*|*.tgz|*.tbz2|*.txz|*.tzst|*.zip|*.7z) ;; *) continue ;; esac ;;
                nax) [[ $item == *.nax ]] || continue ;;
            esac
        fi
        COMPREPLY+=("$item")
    done < <(compgen -f -- "$cur")
}
complete -o filenames -F _nax nax
