# Sourced by the foreground watcher; workers never depend on terminal state.
pnt_ui_start() {
    PNT_TUI=0
    if [ -t 1 ] && [ "${TERM:-dumb}" != dumb ]; then
        PNT_TUI=1
        trap 'pnt_ui_stop' EXIT
        trap 'exit 130' INT
        trap 'exit 143' TERM HUP
        printf '\033[?1049h\033[?25l\033[?7l'
    fi
}

pnt_ui_size() {
    ui_size=$(stty size <&3 2>/dev/null) || ui_size='24 80'
    ui_rows=${ui_size% *}; ui_cols=${ui_size#* }
    [ "$ui_rows" -gt 0 ] || ui_rows=24
    [ "$ui_cols" -gt 0 ] || ui_cols=80
} 3<&1

pnt_ui_plain() {
    # Strip subprocess color, terminal titles and cursor controls before rendering.
    LC_ALL=C sed -E 's/\x1B\][^\x07\x1B]*(\x07|\x1B\\)//g; s/\x1B\[[0-?]*[ -/]*[@-~]//g; s/\r$//' |
        tr '\r\t' '\n ' | LC_ALL=C tr -d '\000-\011\013-\037\177'
}

pnt_ui_recent() {
    [ -f "$1" ] || return 0
    tail -c 65536 -- "$1" | pnt_ui_plain | tail -n "$2"
}

pnt_ui_render() {
    # In small terminals, keep the stage and the newest log lines visible.
    ui_log_rows=$((ui_rows / 3))
    [ "$ui_log_rows" -ge 1 ] || ui_log_rows=1
    ui_log_top=$((ui_rows - ui_log_rows))
    printf '\033[37;44m\033[2J'
    if [ "$ui_log_top" -ge 8 ] && [ "$ui_cols" -ge 24 ]; then
        ui_width=$((ui_cols - 4))
        [ "$ui_width" -le 72 ] || ui_width=72
        ui_left=$(((ui_cols - ui_width) / 2 + 1))
        ui_top=$(((ui_rows - 6) / 2 + 1))
        [ "$ui_top" -le "$((ui_log_top - 7))" ] || ui_top=$((ui_log_top - 7))
        ui_row=$ui_top
        while [ "$ui_row" -lt "$((ui_top + 6))" ]; do
            printf '\033[%s;%sH\033[40m%*s' "$((ui_row + 1))" "$((ui_left + 2))" "$ui_width" ''
            printf '\033[%s;%sH\033[30;47m%*s' "$ui_row" "$ui_left" "$ui_width" ''
            ui_row=$((ui_row + 1))
        done
        printf '\033[%s;%sH\033[34;47m' "$ui_top" "$((ui_left + 2))"
        printf '%s' "$1" | pnt_ui_clip "$((ui_width - 4))"
        printf '\033[%s;%sH\033[30;47m' "$((ui_top + 2))" "$((ui_left + 2))"
        printf '%s' "$3" | pnt_ui_clip "$((ui_width - 4))"
        ui_bar=$((ui_width - 10))
        ui_filled=$((ui_bar * $2 / 100))
        printf '\033[%s;%sH\033[44m%*s\033[100m%*s\033[30;47m %3s%%' \
            "$((ui_top + 4))" "$((ui_left + 2))" "$ui_filled" '' "$((ui_bar - ui_filled))" '' "$2"
    else
        printf '\033[1;1H'
        printf '%s%%  %s' "$2" "$3" | pnt_ui_clip "$ui_cols"
    fi

    if [ "$ui_log_top" -gt 1 ]; then
        printf '\033[%s;1H\033[30;47m\033[2K' "$ui_log_top"
        printf '%s' ' Журнал ' | pnt_ui_clip "$ui_cols"
    fi
    if [ "$ui_rows" -gt 1 ]; then
        ui_row=$((ui_log_top + 1))
        pnt_ui_recent "$4" "$ui_log_rows" | pnt_ui_clip "$ui_cols" |
            while IFS= read -r ui_line || [ -n "$ui_line" ]; do
                printf '\033[%s;1H\033[37;44m%s' "$ui_row" "$ui_line"
                ui_row=$((ui_row + 1))
            done
    fi
}

pnt_ui_clip() {
    LC_ALL=C.UTF-8 sed -E "s/^(.{0,$1}).*/\\1/"
}

pnt_ui_stop() {
    if [ "${PNT_TUI:-0}" -eq 1 ]; then
        printf '\033[0m\033[?7h\033[?25h\033[?1049l'
        PNT_TUI=0
    fi
}
