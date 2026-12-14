// Copyright 2026 The casbin Authors. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

import i18next from "i18next";
import type {AgentToken} from "@/backend/types";
import {Badge} from "@/components/ui/badge";
import {DatabaseProtocols, KubernetesProtocol} from "@/lib/asset";
import * as Setting from "@/lib/setting";

/** The protocols of the assets AI agents can reach through the MCP server. */
export function isAgentProtocol(protocol: string) {
  return protocol === "SSH" || protocol === KubernetesProtocol || DatabaseProtocols.includes(protocol);
}

/** The rules Casvisor applies to AI agents by itself, which are not on the Command rules page. */
export function isBuiltinAgentRule(rule: string | undefined) {
  return Setting.getShortName(rule ?? "").startsWith("builtin-agent-");
}

export function getAgentRuleLabel(rule: string | undefined) {
  const name = Setting.getShortName(rule ?? "");
  switch (name) {
  case "builtin-agent-outside-task":
    return i18next.t("agentToken:Outside the task of the agent");
  case "builtin-agent-sql-write":
    return i18next.t("agentToken:Statement that changes data");
  case "builtin-agent-sql-schema":
    return i18next.t("agentToken:Statement that changes the schema");
  case "builtin-agent-sql-destructive":
    return i18next.t("agentToken:Statement that destroys data");
  }
  return name;
}

export function isAgentTokenPaused(token: {pausedTime?: string}) {
  return Boolean(token.pausedTime);
}

export function formatBytes(bytes: number) {
  if (bytes >= 1024 * 1024) {
    return `${Math.round(bytes / 1024 / 1024 * 10) / 10} MB`;
  }
  if (bytes >= 1024) {
    return `${Math.round(bytes / 1024 * 10) / 10} KB`;
  }
  return `${bytes} B`;
}

export function isAgentTokenOver(token: AgentToken) {
  return Boolean(token.isRevoked) || new Date(token.expireTime).getTime() <= Date.now();
}

export function AgentTokenStatus({token}: {token: AgentToken}) {
  if (token.isRevoked) {
    return <Badge variant="outline">{i18next.t("agentToken:Revoked")}</Badge>;
  }
  if (new Date(token.expireTime).getTime() <= Date.now()) {
    return <Badge variant="outline">{i18next.t("agentToken:Expired")}</Badge>;
  }
  if (isAgentTokenPaused(token)) {
    return <Badge variant="destructive" title={token.pausedReason}>{i18next.t("agentToken:Paused")}</Badge>;
  }
  return null;
}
