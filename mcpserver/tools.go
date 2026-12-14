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

package mcpserver

import (
	"encoding/json"
	"fmt"
	"slices"

	"github.com/casvisor/casvisor/object"
)

type tool struct {
	Name        string                 `json:"name"`
	Title       string                 `json:"title"`
	Description string                 `json:"description"`
	InputSchema map[string]interface{} `json:"inputSchema"`
	Annotations map[string]interface{} `json:"annotations"`
}

func stringProperty(description string) map[string]interface{} {
	return map[string]interface{}{"type": "string", "description": description}
}

func integerProperty(description string) map[string]interface{} {
	return map[string]interface{}{"type": "integer", "description": description}
}

var (
	assetProperty   = stringProperty("The name of the asset, as list_assets gives it")
	accountProperty = stringProperty("The system account to act as, one of the accounts list_assets gives; the asset's own account when left out")
)

var tools = []tool{
	{
		Name:        "list_assets",
		Title:       "List assets",
		Description: "List the servers, databases and Kubernetes clusters you may reach through Casvisor, with their names, the tools that reach each of them and the accounts you may act as.",
		InputSchema: map[string]interface{}{"type": "object", "properties": map[string]interface{}{}},
		Annotations: map[string]interface{}{"readOnlyHint": true, "openWorldHint": false},
	},
	{
		Name:  "exec",
		Title: "Run a command",
		Description: "Run a shell command on an asset and return its exit code and output. It runs with sh -c on Linux and Unix, and in the default shell on Windows. " +
			"The rules of the administrators may block the command or hold it for approval.",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"asset":   assetProperty,
				"command": stringProperty("The command to run"),
				"account": accountProperty,
				"timeout": integerProperty("Seconds before the command is stopped, 120 by default and 1800 at most"),
			},
			"required": []string{"asset", "command"},
		},
		Annotations: map[string]interface{}{"readOnlyHint": false, "destructiveHint": true, "openWorldHint": false},
	},
	{
		Name:        "read_file",
		Title:       "Read a file",
		Description: "Read a text file on an asset, 256 KB at a time from an offset.",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"asset":   assetProperty,
				"path":    stringProperty("The absolute path of the file"),
				"account": accountProperty,
				"offset":  integerProperty("The byte to start reading from, 0 by default"),
				"limit":   integerProperty("How many bytes to read, 262144 by default and 1048576 at most"),
			},
			"required": []string{"asset", "path"},
		},
		Annotations: map[string]interface{}{"readOnlyHint": true, "openWorldHint": false},
	},
	{
		Name:  "write_file",
		Title: "Write a file",
		Description: "Write the whole content of a text file on an asset, creating it if it does not exist. " +
			"Read the file first and send it back in full with your change. The administrators see the change as a diff and may hold it for approval.",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"asset":   assetProperty,
				"path":    stringProperty("The absolute path of the file"),
				"content": stringProperty("The new content of the whole file, 1 MB at most"),
				"account": accountProperty,
			},
			"required": []string{"asset", "path", "content"},
		},
		Annotations: map[string]interface{}{"readOnlyHint": false, "destructiveHint": true, "idempotentHint": true, "openWorldHint": false},
	},
	{
		Name:  "sql_query",
		Title: "Run SQL",
		Description: "Run SQL statements on a database asset (MySQL, PostgreSQL, SQL Server, Oracle, ClickHouse, Dameng), Redis commands one per line, or MongoDB shell calls like db.users.find({}). " +
			"Each statement is checked and recorded on its own, and they run one after another on one connection, so a transaction can span the statements of one call but not two calls. " +
			"Statements that only read run right away; those that change data or the schema may wait for approval, and those that destroy data at once, like DROP, TRUNCATE or an UPDATE or DELETE without a WHERE, are refused by default.",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"asset":    assetProperty,
				"sql":      stringProperty("The statements to run, separated by semicolons"),
				"database": stringProperty("The database to use, the default one of the asset when left out"),
				"account":  accountProperty,
				"max_rows": integerProperty("How many rows of each result to show, 100 by default and 1000 at most"),
				"timeout":  integerProperty("Seconds before the connection is cut, 60 by default and 600 at most"),
			},
			"required": []string{"asset", "sql"},
		},
		Annotations: map[string]interface{}{"readOnlyHint": false, "destructiveHint": true, "openWorldHint": false},
	},
	{
		Name:        "k8s_pods",
		Title:       "List pods",
		Description: "List the namespaces you may reach on a Kubernetes asset and the pods of one of them, with their containers.",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"asset":     assetProperty,
				"namespace": stringProperty("The namespace, the default one of the asset when left out"),
				"account":   accountProperty,
			},
			"required": []string{"asset"},
		},
		Annotations: map[string]interface{}{"readOnlyHint": true, "openWorldHint": false},
	},
	{
		Name:  "k8s_exec",
		Title: "Run a command in a container",
		Description: "Run a command with sh -c in a container of a pod of a Kubernetes asset and return its exit code and output. " +
			"The rules of the administrators may block the command or hold it for approval.",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"asset":     assetProperty,
				"namespace": stringProperty("The namespace of the pod, the default one of the asset when left out"),
				"pod":       stringProperty("The name of the pod, as k8s_pods gives it"),
				"container": stringProperty("The container, the first one of the pod when left out"),
				"command":   stringProperty("The command to run"),
				"account":   accountProperty,
				"timeout":   integerProperty("Seconds before the command is stopped, 120 by default and 1800 at most"),
			},
			"required": []string{"asset", "pod", "command"},
		},
		Annotations: map[string]interface{}{"readOnlyHint": false, "destructiveHint": true, "openWorldHint": false},
	},
	{
		Name:        "k8s_logs",
		Title:       "Read the log of a container",
		Description: "Read the last lines of the log of a container of a pod of a Kubernetes asset.",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"asset":     assetProperty,
				"namespace": stringProperty("The namespace of the pod, the default one of the asset when left out"),
				"pod":       stringProperty("The name of the pod, as k8s_pods gives it"),
				"container": stringProperty("The container, the first one of the pod when left out"),
				"lines":     integerProperty("How many lines from the end to read, 200 by default and 5000 at most"),
				"previous":  map[string]interface{}{"type": "boolean", "description": "Read the log of the container before it last restarted"},
				"account":   accountProperty,
			},
			"required": []string{"asset", "pod"},
		},
		Annotations: map[string]interface{}{"readOnlyHint": true, "openWorldHint": false},
	},
	{
		Name:  "start_task",
		Title: "Start a task",
		Description: "Say what you are about to do before you work on the assets: what the user asked you to do and why, and the assets you need. " +
			"The reviewers see it next to each of your commands, and anything you do on an asset not named here waits for approval. Starting a task ends the one before.",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"summary": stringProperty("What the user asked you to do and why, in a sentence or two"),
				"assets": map[string]interface{}{
					"type":        "array",
					"items":       map[string]interface{}{"type": "string"},
					"description": "The names of the assets the task needs, as list_assets gives them; leave it out when you don't know yet",
				},
			},
			"required": []string{"summary"},
		},
		Annotations: map[string]interface{}{"readOnlyHint": false, "destructiveHint": false, "openWorldHint": false},
	},
	{
		Name:        "finish_task",
		Title:       "Finish the task",
		Description: "Finish the task you started, with what you did and how it ended.",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"result": stringProperty("What you did and how it ended, in a sentence or two"),
			},
		},
		Annotations: map[string]interface{}{"readOnlyHint": false, "destructiveHint": false, "openWorldHint": false},
	},
}

type toolArguments struct {
	Asset     string   `json:"asset"`
	Account   string   `json:"account"`
	Command   string   `json:"command"`
	Timeout   int      `json:"timeout"`
	Path      string   `json:"path"`
	Offset    int64    `json:"offset"`
	Limit     int      `json:"limit"`
	Content   string   `json:"content"`
	Sql       string   `json:"sql"`
	Database  string   `json:"database"`
	MaxRows   int      `json:"max_rows"`
	Namespace string   `json:"namespace"`
	Pod       string   `json:"pod"`
	Container string   `json:"container"`
	Lines     int      `json:"lines"`
	Previous  bool     `json:"previous"`
	Summary   string   `json:"summary"`
	Assets    []string `json:"assets"`
	Result    string   `json:"result"`
}

// callTool runs the tool, nil meaning that there is no such tool.
func callTool(caller *object.AgentCaller, name string, arguments json.RawMessage) (*object.AgentResult, error) {
	var args toolArguments
	if len(arguments) != 0 && string(arguments) != "null" {
		err := json.Unmarshal(arguments, &args)
		if err != nil {
			return &object.AgentResult{Text: fmt.Sprintf("Invalid arguments: %s", err.Error()), IsError: true}, nil
		}
	}

	if !slices.ContainsFunc(tools, func(t tool) bool { return t.Name == name }) {
		return nil, nil
	}
	res, err := caller.Check(name)
	if err != nil || res != nil {
		return res, err
	}

	switch name {
	case "list_assets":
		return caller.ListAssets()
	case "exec":
		return caller.Exec(args.Asset, args.Account, args.Command, args.Timeout)
	case "read_file":
		return caller.ReadFile(args.Asset, args.Account, args.Path, args.Offset, args.Limit)
	case "write_file":
		return caller.WriteFile(args.Asset, args.Account, args.Path, args.Content)
	case "sql_query":
		return caller.SqlQuery(args.Asset, args.Account, args.Database, args.Sql, args.MaxRows, args.Timeout)
	case "k8s_pods":
		return caller.K8sPods(args.Asset, args.Account, args.Namespace)
	case "k8s_exec":
		return caller.K8sExec(args.Asset, args.Account, args.Namespace, args.Pod, args.Container, args.Command, args.Timeout)
	case "k8s_logs":
		return caller.K8sLogs(args.Asset, args.Account, args.Namespace, args.Pod, args.Container, args.Lines, args.Previous)
	case "start_task":
		return caller.StartTask(args.Summary, args.Assets)
	case "finish_task":
		return caller.FinishTask(args.Result)
	}
	return nil, nil
}
