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

import * as React from "react";
import i18next from "i18next";
import {Link, useParams} from "react-router-dom";
import {ArrowLeft, Pause, Play} from "lucide-react";
import * as AgentTokenBackend from "@/backend/AgentTokenBackend";
import type {AgentTask, AgentTimeline, Command} from "@/backend/types";
import {ConfirmButton} from "@/components/common/ConfirmButton";
import {PageHeader} from "@/components/crud/PageHeader";
import {Badge} from "@/components/ui/badge";
import {Button} from "@/components/ui/button";
import {Card, CardContent, CardDescription, CardHeader, CardTitle} from "@/components/ui/card";
import {AgentTokenStatus, formatBytes, getAgentRuleLabel, isAgentTokenOver, isAgentTokenPaused} from "@/lib/agent";
import {cn} from "@/lib/utils";
import * as Setting from "@/lib/setting";

function getCommandOutcome(command: Command) {
  if (command.action === "Block" || (command.error && !command.duration && !command.output)) {
    return {label: command.action === "Block" ? i18next.t("agentToken:Blocked") : i18next.t("agentToken:Not run"), variant: "destructive" as const};
  }
  if (command.error) {
    return {label: i18next.t("agentToken:Failed"), variant: "secondary" as const};
  }
  return {label: i18next.t("agentToken:Done"), variant: "outline" as const};
}

function CommandItem({command}: {command: Command}) {
  const [open, setOpen] = React.useState(false);
  const outcome = getCommandOutcome(command);
  const guarded = (command.redacted ?? 0) + (command.withheld ?? 0) > 0;
  return (
    <div className="space-y-2 border-l-2 border-muted py-2 pl-4">
      <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
        <span>{Setting.getFormattedDate(command.createdTime)}</span>
        {command.tool ? <Badge variant="secondary" className="font-mono">{command.tool}</Badge> : null}
        {command.asset ? <Link to={`/assets/${Setting.getIdPath(command.asset)}`} className="underline-offset-4 hover:underline">{Setting.getShortName(command.asset)}</Link> : null}
        <Badge variant={outcome.variant}>{outcome.label}</Badge>
        {command.rule ? <span>{i18next.t("command:Rule")}: {getAgentRuleLabel(command.rule)}</span> : null}
        {command.reviewer ? <span>{i18next.t("agentToken:Reviewed by {{name}}", {name: Setting.getShortName(command.reviewer)})}</span> : null}
        {command.duration ? <span>{command.duration} ms</span> : null}
        {command.redacted ? <Badge variant="outline">{i18next.t("agentToken:{{count}} secrets redacted", {count: command.redacted})}</Badge> : null}
        {command.withheld ? <Badge variant="outline" className="border-amber-500 text-amber-700 dark:text-amber-400">{i18next.t("agentToken:{{count}} lines withheld", {count: command.withheld})}</Badge> : null}
      </div>
      <pre className="whitespace-pre-wrap break-all rounded-md bg-muted px-3 py-2 font-mono text-xs">{command.text}</pre>
      {command.error ? <p className="text-xs text-destructive">{command.error}</p> : null}
      {command.output ? (
        <div>
          <button type="button" className="text-xs font-medium text-primary" onClick={() => setOpen(!open)}>
            {open ? i18next.t("agentToken:Hide what the agent got back") : i18next.t("agentToken:Show what the agent got back")}
          </button>
          {open ? (
            <pre className={cn("mt-1 max-h-96 overflow-auto whitespace-pre-wrap break-all rounded-md border px-3 py-2 font-mono text-xs", guarded && "border-amber-500/60")}>{command.output}</pre>
          ) : null}
        </div>
      ) : null}
    </div>
  );
}

function TaskCard({task, commands}: {task: AgentTask | null; commands: Command[]}) {
  return (
    <Card>
      <CardHeader className="gap-1">
        <div className="flex flex-wrap items-center gap-2">
          <CardTitle className="text-base">{task ? task.summary : i18next.t("agentToken:Without a task")}</CardTitle>
          {task ? <Badge variant={task.status === "Active" ? "default" : "outline"}>{i18next.t(`agentToken:${task.status}`)}</Badge> : null}
        </div>
        {task ? (
          <CardDescription>
            {[
              Setting.getFormattedDate(task.createdTime),
              task.assets?.length ? `${i18next.t("general:Assets")}: ${task.assets.join(", ")}` : i18next.t("agentToken:Assets not named"),
              i18next.t("agentToken:{{count}} actions", {count: commands.length}),
            ].join(", ")}
          </CardDescription>
        ) : null}
        {task?.result ? <p className="text-sm">{i18next.t("agentToken:Result")}: {task.result}</p> : null}
      </CardHeader>
      {commands.length ? (
        <CardContent className="space-y-1">
          {commands.map((command) => <CommandItem key={command.name} command={command} />)}
        </CardContent>
      ) : null}
    </Card>
  );
}

function Counter({label, value, max}: {label: string; value: string; max: string}) {
  return (
    <div className="rounded-md border px-3 py-2">
      <div className="text-xs text-muted-foreground">{label}</div>
      <div className="text-lg font-semibold">{value}<span className="text-sm font-normal text-muted-foreground"> / {max}</span></div>
    </div>
  );
}

/** What the AI agent of a token did: its tasks and, under each, its commands with what it got back. */
export default function AgentTokenTimelinePage() {
  const {owner = "", name = ""} = useParams();
  const id = `${owner}/${name}`;
  const [timeline, setTimeline] = React.useState<AgentTimeline | null>(null);

  const refresh = React.useCallback(async() => {
    const res = await AgentTokenBackend.getAgentTimeline(id);
    if (res.status === "ok") {
      setTimeline(res.data);
    } else {
      Setting.showMessage("error", res.msg);
    }
  }, [id]);

  React.useEffect(() => {
    refresh();
    const timer = window.setInterval(refresh, 10000);
    return () => window.clearInterval(timer);
  }, [refresh]);

  const run = async(call: Promise<any>) => {
    const res = await call;
    if (res.status === "ok") {
      refresh();
    } else {
      Setting.showMessage("error", res.msg);
    }
  };

  const groups = React.useMemo(() => {
    if (!timeline) {
      return [];
    }
    const tasks = timeline.tasks ?? [];
    const byTask = new Map<string, Command[]>();
    const loose: Command[] = [];
    for (const command of timeline.commands ?? []) {
      if (command.task && tasks.some((task) => task.name === command.task)) {
        byTask.set(command.task, [...(byTask.get(command.task) ?? []), command]);
      } else {
        loose.push(command);
      }
    }
    const result: {task: AgentTask | null; commands: Command[]; time: string}[] = tasks.map((task) => ({task, commands: byTask.get(task.name) ?? [], time: task.createdTime}));
    if (loose.length) {
      result.push({task: null, commands: loose, time: loose[0].createdTime});
    }
    return result.sort((a, b) => b.time.localeCompare(a.time));
  }, [timeline]);

  const token = timeline?.token;
  const limit = (value: number | undefined) => (value ? String(value) : "∞");

  return (
    <div className="space-y-4">
      <PageHeader
        title={token ? (token.displayName || token.name) : i18next.t("agentToken:Agent timeline")}
        description={i18next.t("agentToken:What the agent did with this token, newest first, with the tasks it said it was on, each command and what it got back")}
        actions={(
          <div className="flex items-center gap-2">
            <Button variant="outline" asChild>
              <Link to="/agent-tokens"><ArrowLeft />{i18next.t("general:Agent tokens")}</Link>
            </Button>
            {token && !isAgentTokenOver(token) ? (
              <>
                {isAgentTokenPaused(token) ? (
                  <Button variant="outline" onClick={() => run(AgentTokenBackend.resumeAgentToken(id))}><Play />{i18next.t("agentToken:Resume")}</Button>
                ) : (
                  <Button variant="outline" onClick={() => run(AgentTokenBackend.pauseAgentToken(id))}><Pause />{i18next.t("agentToken:Pause")}</Button>
                )}
                <ConfirmButton variant="destructive" onConfirm={() => run(AgentTokenBackend.revokeAgentToken(id))}>{i18next.t("agentToken:Revoke")}</ConfirmButton>
              </>
            ) : null}
          </div>
        )}
      />

      {token ? (
        <Card>
          <CardHeader className="gap-2">
            <div className="flex flex-wrap items-center gap-2 text-sm">
              <AgentTokenStatus token={token} />
              <span>{i18next.t("general:User")}: {Setting.getShortName(token.user)}</span>
              <span className="text-muted-foreground">{i18next.t("agentToken:Expire time")}: {Setting.getFormattedDate(token.expireTime)}</span>
              {token.readOnly ? <Badge variant="secondary">{i18next.t("agentToken:Read-only")}</Badge> : null}
              {token.requireTask ? <Badge variant="outline">{i18next.t("agentToken:Task required")}</Badge> : null}
            </div>
            {isAgentTokenPaused(token) ? (
              <p className="text-sm text-destructive">{i18next.t("agentToken:Paused at {{time}}, {{reason}}", {time: Setting.getFormattedDate(token.pausedTime), reason: token.pausedReason})}</p>
            ) : null}
          </CardHeader>
          <CardContent className="grid grid-cols-1 gap-3 sm:grid-cols-3">
            <Counter label={i18next.t("agentToken:Commands")} value={String(token.commandCount ?? 0)} max={limit(token.maxCommands)} />
            <Counter label={i18next.t("agentToken:Written")} value={formatBytes(token.writeBytes ?? 0)} max={token.maxWriteBytes ? formatBytes(token.maxWriteBytes) : "∞"} />
            <Counter label={i18next.t("agentToken:Refusals")} value={String(token.denialCount ?? 0)} max={limit(token.maxDenials)} />
          </CardContent>
        </Card>
      ) : null}

      {timeline && groups.length === 0 ? (
        <p className="py-10 text-center text-sm text-muted-foreground">{i18next.t("agentToken:The agent has not done anything with this token yet")}</p>
      ) : null}
      {groups.map((group) => <TaskCard key={group.task?.name ?? "loose"} task={group.task} commands={group.commands} />)}
    </div>
  );
}
