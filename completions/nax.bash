_nax() {
    local cmd=${COMP_WORDS[1]} cur=${COMP_WORDS[COMP_CWORD]} prev=${COMP_WORDS[COMP_CWORD-1]}
    local words="" opts="--help --help-all --password --no-input" kind=file item
    local pack="--chdir --git-ignore --level --threads --quiet --no-smart-group --no-dedup --no-xattrs --keep-parents --strip-components --absolute-paths --page-size"
    if (( COMP_CWORD == 1 )); then
        words="c d l t a rm info compact passwd completion --help --version"
    elif [[ $cmd == completion ]]; then
        words="bash zsh fish"
    else
        case $cmd in
            c|create|compress) opts="$opts $pack --output --force --force-format --encrypt --plaintext-index" ;;
            d|x|extract|decompress) opts="$opts --chdir --threads --quiet --no-xattrs --no-smart-dir --preserve-permissions --absolute-paths"; kind=archive ;;
            l|ls|list) opts="$opts --tree --json --long"; kind=archive ;;
            a|append) opts="$opts $pack"; (( COMP_CWORD == 2 )) && kind=nax ;;
            t|test|verify) opts="$opts --quiet --threads"; kind=nax ;;
            passwd|rekey) opts="$opts --new-password --quiet"; kind=nax ;;
            *) opts="$opts --quiet"; kind=nax ;;
        esac
        case $prev in
            -C|--chdir) kind=directory ;;
            -o|--out|--output) case $cmd in d|x|extract|decompress) kind=directory ;; *) kind=file ;; esac ;;
            -l|--level) words="0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22" ;;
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
