set -euo pipefail
mkdir -p dist
rm -f deploy/bundle/*.exe deploy/bundle/*.dll deploy/bundle/bundle.json
entries=()
add() { # component version source file name
  cp "$3" "deploy/bundle/$4"
  cp "$3" "dist/$4"
  entries+=("$(jq -n --arg c "$1" --arg v "$2" --arg f "$4" --arg s "$(sha256sum "deploy/bundle/$4" | cut -d' ' -f1)" \
    --argjson n "$(stat -c %s "deploy/bundle/$4")" '{component:$c, version:$v, os:"windows", arch:"x86_64", file:$f, sha256:$s, size:$n}')")
}
add tray         "$AV" dist-agent/itkj-tray.exe          "itkj-tray-${AV}-windows-x86_64.exe"
add agent        "$AV" dist-agent/itkj-agent.exe         "itkj-agent-${AV}-windows-x86_64.exe"
add jit_broker   "$AV" dist-agent/itkj-jit-broker.exe    "itkj-jit-broker-${AV}-windows-x86_64.exe"
add jit_ui       "$AV" dist-agent/itkj-jit-ui.exe        "itkj-jit-ui-${AV}-windows-x86_64.exe"
add jit_credprov "$AV" dist-agent/itkj_jit_credprov.dll  "itkj-jit-credprov-${AV}-windows-x86_64.dll"
add jit_elevprov "$AV" dist-agent/itkj_jit_elevprov.dll  "itkj-jit-elevprov-${AV}-windows-x86_64.dll"
add remote       "$RV" "dist-remote/ITKJ-Remote-${RV}-install.exe"        "ITKJ-Remote-${RV}-install.exe"
add viewer       "$RV" "dist-remote/ITKJ-Remote-Viewer-${RV}-install.exe" "ITKJ-Remote-Viewer-${RV}-install.exe"
printf '%s\n' "${entries[@]}" | jq -s '{builds: .}' > deploy/bundle/bundle.json
cat deploy/bundle/bundle.json

