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
	"slices"
	"strings"
	"time"

	"github.com/casvisor/casvisor/util"
	"xorm.io/core"
)

const (
	AgentTaskActive   = "Active"
	AgentTaskFinished = "Finished"
	// AgentTaskReplaced is a task the agent left for another one without finishing it
	AgentTaskReplaced = "Replaced"

	agentTaskSummaryLimit = 1000
)

// AgentTask is what an agent says it is about to do, which the reviewers see next to each of its
// commands; an agent touching an asset its task did not name needs an approval.
type AgentTask struct {
	Owner       string `xorm:"varchar(100) notnull pk" json:"owner"`
	Name        string `xorm:"varchar(100) notnull pk" json:"name"`
	CreatedTime string `xorm:"varchar(100) index" json:"createdTime"`

	Token   string `xorm:"varchar(200) index" json:"token"`
	User    string `xorm:"varchar(200)" json:"user"`
	Summary string `xorm:"varchar(1000)" json:"summary"`
	// Assets are the assets the agent said it needs, any it may reach when empty
	Assets []string `xorm:"mediumtext" json:"assets"`

	Status       string `xorm:"varchar(20)" json:"status"`
	FinishedTime string `xorm:"varchar(100)" json:"finishedTime"`
	Result       string `xorm:"varchar(1000)" json:"result"`
}

func (task *AgentTask) GetId() string {
	return util.GetIdFromOwnerAndName(task.Owner, task.Name)
}

// getActiveAgentTask returns the task the agent of the token is on, nil when there is none.
func getActiveAgentTask(token *AgentToken) (*AgentTask, error) {
	task := &AgentTask{}
	existed, err := adapter.engine.Where("owner = ? and token = ? and status = ?", token.Owner, token.GetId(), AgentTaskActive).
		Desc("created_time").Get(task)
	if err != nil || !existed {
		return nil, err
	}
	return task, nil
}

// GetAgentTasks returns the tasks of the agent of the token, the latest first.
func GetAgentTasks(token *AgentToken) ([]*AgentTask, error) {
	tasks := []*AgentTask{}
	err := adapter.engine.Where("owner = ? and token = ?", token.Owner, token.GetId()).Desc("created_time").Limit(500).Find(&tasks)
	return tasks, err
}

func endAgentTask(task *AgentTask, status string, result string) error {
	task.Status = status
	task.FinishedTime = time.Now().Format(time.RFC3339)
	task.Result = truncateRunes(strings.TrimSpace(result), agentTaskSummaryLimit)
	_, err := adapter.engine.ID(core.PK{task.Owner, task.Name}).Cols("status", "finished_time", "result").Update(task)
	return err
}

// StartTask declares what the agent is about to do, ending the task it was on.
func (c *AgentCaller) StartTask(summary string, assets []string) (*AgentResult, error) {
	summary = strings.TrimSpace(summary)
	if len([]rune(summary)) < 10 {
		return agentError("Describe the task in a sentence or two: what the user asked you to do and why, which the reviewers see next to your commands."), nil
	}
	summary = truncateRunes(summary, agentTaskSummaryLimit)

	names := []string{}
	for _, name := range assets {
		name = strings.TrimSpace(name)
		if owner, rest, ok := strings.Cut(name, "/"); ok && owner == c.Token.Owner {
			name = rest
		}
		if name == "" || slices.Contains(names, name) {
			continue
		}
		if len(c.Token.Assets) != 0 && !slices.Contains(c.Token.Assets, name) {
			return agentError("This agent token does not cover the asset: %s, call list_assets to see the assets you can reach.", name), nil
		}
		asset, err := getAsset(c.Token.Owner, name)
		if err != nil {
			return nil, err
		}
		if asset == nil {
			return agentError("The asset: %s does not exist, call list_assets to see the assets you can reach.", name), nil
		}
		names = append(names, name)
	}

	old, err := getActiveAgentTask(c.Token)
	if err != nil {
		return nil, err
	}
	if old != nil {
		err = endAgentTask(old, AgentTaskReplaced, "")
		if err != nil {
			return nil, err
		}
	}

	task := &AgentTask{
		Owner:       c.Token.Owner,
		Name:        util.GenerateId(),
		CreatedTime: time.Now().Format(time.RFC3339),
		Token:       c.Token.GetId(),
		User:        c.Token.User,
		Summary:     summary,
		Assets:      names,
		Status:      AgentTaskActive,
	}
	_, err = adapter.engine.Insert(task)
	if err != nil {
		return nil, err
	}

	text := "Task started. The reviewers see it next to each of your commands."
	if len(names) != 0 {
		text += fmt.Sprintf(" It covers the assets: %s, anything you do on another asset waits for approval.", strings.Join(names, ", "))
	}
	text += " Call finish_task with what you did when you are done."
	return &AgentResult{Text: text}, nil
}

// FinishTask ends the task the agent is on, with what it did.
func (c *AgentCaller) FinishTask(result string) (*AgentResult, error) {
	task, err := getActiveAgentTask(c.Token)
	if err != nil {
		return nil, err
	}
	if task == nil {
		return agentError("There is no task to finish, start one with start_task."), nil
	}
	err = endAgentTask(task, AgentTaskFinished, result)
	if err != nil {
		return nil, err
	}
	return &AgentResult{Text: "Task finished."}, nil
}

// getOutsideTaskRule returns the rule that holds an action on an asset the task did not name, nil
// when the task covers the asset.
func getOutsideTaskRule(task *AgentTask, asset *Asset) *CommandRule {
	if task == nil || len(task.Assets) == 0 || slices.Contains(task.Assets, asset.Name) {
		return nil
	}
	return &CommandRule{
		Owner:       asset.Owner,
		Name:        "builtin-agent-outside-task",
		DisplayName: "Outside the task of the agent",
		Action:      CommandActionReview,
		IsEnabled:   true,
	}
}
