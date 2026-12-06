// SPDX-FileCopyrightText: 2026 casareanderson
// SPDX-License-Identifier: MIT

#pragma once
// Documentation addresses only. Copy to site_config.h and configure your LAN.
// All clients share this fixed SSH destination; clients cannot choose a target.
#define WD_BRIDGE_TARGET_IP "192.0.2.20"
#define WD_BRIDGE_SSH_PORT 22
#define WD_BRIDGE_HEALTH_PORT 22
#define WD_GATEWAY_IP "192.0.2.1"
#define WD_BROADCAST_IP "192.0.2.255"
#define WD_TARGETS { \
  {"Wake target", WD_BRIDGE_TARGET_IP, WD_BRIDGE_SSH_PORT, TCP}, \
  {"Router", WD_GATEWAY_IP, 80, TCP} \
}
#define WD_WAKE_INDEXES {0}
#define WD_WAKE_MACS {{0x02, 0x00, 0x00, 0x00, 0x00, 0x20}}
