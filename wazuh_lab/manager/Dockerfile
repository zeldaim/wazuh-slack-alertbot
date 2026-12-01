# Wazuh manager - ZenSOC 검증용. SSH 인증 로그(/zen/logs/auth.log)를 실시간으로 읽어 기본 룰셋(sshd · PAM)으로 판정한다.
# 이미지는 api-defense-lab 의 wazuh 모듈과 같은 다이제스트.
FROM wazuh/wazuh-manager:4.14.10@sha256:eabfa7ee4e63acb51c2130fa0583e30f843d030b091cf45a4fbd93d78fa21517
COPY zen-init.sh /etc/cont-init.d/1-zen-config
# filebeat(경보 → Wazuh indexer)는 쓰지 않는다 - 경보는 봇이 alerts.json 을 직접 읽는다
RUN chmod 755 /etc/cont-init.d/1-zen-config && rm -rf /etc/services.d/filebeat
