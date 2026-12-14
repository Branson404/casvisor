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

package object

import (
	"fmt"
	"strings"

	"github.com/beego/beego/logs"
	"github.com/casvisor/casvisor/util"
	"xorm.io/core"
)

func (token *AgentToken) IsPaused() bool {
	return token.PausedTime != ""
}

// PauseAgentToken stops the agent of the token until its user resumes it, and ends its sessions.
func PauseAgentToken(token *AgentToken, reason string) error {
	reason = truncateRunes(reason, 500)
	now := util.GetCurrentTime()
	affected, err := adapter.engine.ID(core.PK{token.Owner, token.Name}).Where("paused_time = '' or paused_time is null").
		Cols("paused_time", "paused_reason").Update(&AgentToken{PausedTime: now, PausedReason: reason})
	if err != nil {
		return err
	}
	token.PausedTime, token.PausedReason = now, reason
	if affected == 0 {
		return nil
	}
	closeAgentTokenSessions(token.Name, "The agent token has been paused: "+reason)
	notifyAgentTokenPaused(token)
	return nil
}

// ResumeAgentToken lets the agent go on and starts its counts again from 0.
func ResumeAgentToken(token *AgentToken) error {
	_, err := adapter.engine.ID(core.PK{token.Owner, token.Name}).
		Cols("paused_time", "paused_reason", "command_count", "write_bytes", "denial_count").
		Update(&AgentToken{})
	if err != nil {
		return err
	}
	token.PausedTime, token.PausedReason = "", ""
	token.CommandCount, token.WriteBytes, token.DenialCount = 0, 0, 0
	return nil
}

func (c *AgentCaller) getTokenUrl() string {
	if c.BaseUrl == "" {
		return "the Agent tokens page of Casvisor"
	}
	return fmt.Sprintf("%s/agent-tokens/%s", c.BaseUrl, c.Token.Name)
}

func (c *AgentCaller) pausedResult() *AgentResult {
	return agentError("Paused: %s. Nothing more runs with this agent token. Stop here and tell the user, who can look at what the agent did and resume the token at %s.",
		strings.TrimSuffix(c.Token.PausedReason, "."), c.getTokenUrl())
}

// pause pauses the token and returns what the agent is told.
func (c *AgentCaller) pause(reason string) *AgentResult {
	err := PauseAgentToken(c.Token, reason)
	if err != nil {
		logs.Error("failed to pause the agent token: %s: %s", c.Token.GetId(), err.Error())
	}
	return c.pausedResult()
}

// countCommand counts an action of the agent that is about to run, and pauses the token when it
// has run as many as it may.
func (c *AgentCaller) countCommand() *AgentResult {
	token := c.Token
	if token.MaxCommands > 0 && token.CommandCount >= token.MaxCommands {
		return c.pause(fmt.Sprintf("the agent has run the %d commands its token allows", token.MaxCommands))
	}
	_, err := adapter.engine.ID(core.PK{token.Owner, token.Name}).Incr("command_count").Update(&AgentToken{})
	if err != nil {
		logs.Error("failed to count a command of the agent token: %s: %s", token.GetId(), err.Error())
	}
	token.CommandCount++
	return nil
}

// countWrite counts the bytes the agent is about to write, and pauses the token instead when they
// would go over what it may write.
func (c *AgentCaller) countWrite(n int64) *AgentResult {
	token := c.Token
	if token.MaxWriteBytes > 0 && token.WriteBytes+n > token.MaxWriteBytes {
		return c.pause(fmt.Sprintf("the agent would write more than the %d bytes its token allows", token.MaxWriteBytes))
	}
	_, err := adapter.engine.ID(core.PK{token.Owner, token.Name}).Incr("write_bytes", n).Update(&AgentToken{})
	if err != nil {
		logs.Error("failed to count the writes of the agent token: %s: %s", token.GetId(), err.Error())
	}
	token.WriteBytes += n
	return nil
}

// countDenial counts an action of the agent that a rule blocked or a reviewer rejected, and
// pauses the token when the agent keeps being refused, which is how an agent trying to get
// around the rules looks.
func (c *AgentCaller) countDenial() {
	token := c.Token
	_, err := adapter.engine.ID(core.PK{token.Owner, token.Name}).Incr("denial_count").Update(&AgentToken{})
	if err != nil {
		logs.Error("failed to count a denial of the agent token: %s: %s", token.GetId(), err.Error())
	}
	token.DenialCount++
	if token.MaxDenials > 0 && token.DenialCount >= token.MaxDenials {
		c.pause(fmt.Sprintf("the agent was refused %d times, it may be trying to get around the rules", token.DenialCount))
	}
}
