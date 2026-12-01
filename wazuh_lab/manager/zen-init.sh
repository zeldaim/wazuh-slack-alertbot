#!/usr/bin/with-contenv bash
# 0-wazuh-init(설정 준비) 뒤 · 매니저 시작 전에 실행된다.
set -e
CONF=/var/ossec/etc/ossec.conf

# 취약점 탐지 · 인덱서 끄기 (필수) - 켜 두면 CVE 데이터를 내려받아 컨테이너가 수 GB 로 커진다 (api-defense-lab 2026-11-18 사고)
sed -i '/<vulnerability-detection>/,/<\/vulnerability-detection>/ s#<enabled>yes</enabled>#<enabled>no</enabled>#' "$CONF"
sed -i '/<indexer>/,/<\/indexer>/ s#<enabled>yes</enabled>#<enabled>no</enabled>#' "$CONF"
rm -rf /var/ossec/queue/vd/* 2>/dev/null || true

# SSH 인증 로그를 syslog 형식으로 실시간 읽기 (한 번만 추가)
grep -q '/zen/logs/auth.log' "$CONF" || cat >> "$CONF" <<'EOF'
<ossec_config>
  <localfile>
    <log_format>syslog</log_format>
    <location>/zen/logs/auth.log</location>
  </localfile>
</ossec_config>
EOF
echo "[zen] 취약점 탐지 끔 · /zen/logs/auth.log 실시간"
