#!/usr/bin/env bash
# Run from the checkout root in Linux / WSL2 with Go, VHS 2, Python 3,
# Bubblewrap, FFmpeg (libx264, drawtext), JetBrains Mono and DejaVu Sans.
set -euo pipefail

bwrap --ro-bind / / --dev /dev --proc /proc --die-with-parent --new-session --unshare-pid -- /bin/true

mkdir -p media
vhs docs/demo.tape
test "$(wc -c < docs/demo.gif)" -lt 3000000

# Keep the whole terminal visible. Larger captions repeat each beat for phone screens.
sans=$(fc-match -f '%{file}' 'DejaVu Sans:style=Bold')
mono=$(fc-match -f '%{file}' 'JetBrains Mono:style=Bold')
title="parry — Say it in English. Run it safely."
ffmpeg -hide_banner -loglevel error -y \
  -i media/parry-demo-16x9.mp4 -i contrib/windows-terminal/parry.png \
  -filter_complex "
    [1:v]scale=156:156:flags=lanczos[icon];
    [0:v]scale=1080:608:flags=lanczos,setsar=1,pad=1080:1920:0:656:color=0x0B0D12[screen];
    [screen][icon]overlay=(W-w)/2:216,
    drawtext=fontfile=$sans:text='parry — Say it in English.':fontsize=58:fontcolor=0xF6F1E7:x=(w-tw)/2:y=419,
    drawtext=fontfile=$sans:text='Run it safely.':fontsize=70:fontcolor=0xAEB6FF:x=(w-tw)/2:y=506,
    drawbox=x=352:y=1350:w=82:h=6:color=0xAEB6FF:t=fill,
    drawbox=x=450:y=1350:w=82:h=6:color=0x393C4E:t=fill,
    drawbox=x=548:y=1350:w=82:h=6:color=0x393C4E:t=fill,
    drawbox=x=646:y=1350:w=82:h=6:color=0x393C4E:t=fill,
    drawbox=x=450:y=1350:w=82:h=6:color=0xAEB6FF:t=fill:enable='gte(t,4.6)',
    drawbox=x=548:y=1350:w=82:h=6:color=0xAEB6FF:t=fill:enable='gte(t,9.0)',
    drawbox=x=646:y=1350:w=82:h=6:color=0xAEB6FF:t=fill:enable='gte(t,17.6)',
    drawtext=fontfile=$sans:text='Run a shell command':fontsize=48:fontcolor=white:x=(w-tw)/2:y=1415:enable='lt(t,4.6)',
    drawtext=fontfile=$sans:text='Explain flags offline':fontsize=48:fontcolor=white:x=(w-tw)/2:y=1415:enable='gte(t,4.6)*lt(t,9.0)',
    drawtext=fontfile=$sans:text='Preview the file change':fontsize=48:fontcolor=white:x=(w-tw)/2:y=1415:enable='gte(t,9.0)*lt(t,17.6)',
    drawtext=fontfile=$sans:text='Block a risky pipeline':fontsize=48:fontcolor=white:x=(w-tw)/2:y=1415:enable='gte(t,17.6)',
    drawtext=fontfile=$mono:text='github.com/Itinerant18/parry':fontsize=32:fontcolor=0xAEB6FF:x=(w-tw)/2:y=1540
  " -an -c:v libx264 -crf 15 -preset medium -pix_fmt yuv420p -movflags +faststart \
  -metadata title="$title" media/parry-demo-9x16.mp4
