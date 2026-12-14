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
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

const (
	agentLogDefaultLines = 200
	agentLogMaxLines     = 5000
	agentLogMaxBytes     = 256 * 1024
)

// resolveKubernetes finds the Kubernetes asset and what the user may do in its namespaces, with
// the namespace of the asset, or "default", when none is given.
func (c *AgentCaller) resolveKubernetes(assetName string, account string, namespace string) (*Asset, *Asset, string, string, *KubernetesScope, error) {
	asset, target, account, err := c.resolveAssetOf(assetName, account, "", agentKindKubernetes)
	if err != nil {
		return nil, nil, "", "", nil, err
	}
	_, scope, err := GetKubernetesAccess(c.User, asset, account, c.ClientIp)
	if err != nil {
		return nil, nil, "", "", nil, err
	}
	namespace = strings.TrimSpace(namespace)
	if namespace == "" {
		namespace = strings.TrimSpace(asset.Database)
	}
	if namespace == "" {
		namespace = "default"
	}
	if !IsKubernetesName(namespace) {
		return nil, nil, "", "", nil, fmt.Errorf("the namespace: %s is invalid", namespace)
	}
	if !scope.CanRead(namespace) {
		return nil, nil, "", "", nil, fmt.Errorf("you have no permission to the namespace: %s of the asset: %s", namespace, asset.Name)
	}
	return asset, target, account, namespace, scope, nil
}

// K8sPods lists the namespaces the agent may reach on a Kubernetes asset and the pods of one of them.
func (c *AgentCaller) K8sPods(assetName string, account string, namespace string) (*AgentResult, error) {
	asset, target, account, namespace, scope, err := c.resolveKubernetes(assetName, account, namespace)
	if err != nil {
		return agentError("%s", err.Error()), nil
	}
	s, err := c.getSession(asset, account)
	if err != nil {
		return nil, err
	}
	text := "list pods -n " + namespace
	rule, err := MatchCommandRule(c.User, asset, text)
	if err != nil {
		return nil, err
	}
	command, res, err := c.checkCommand(asset, s.id, AgentToolK8sPods, rule, text)
	if err != nil || res != nil {
		return res, err
	}

	start := time.Now()
	pods, err := GetKubernetesPods(target, namespace, scope)
	if err != nil {
		return c.finish(command, start, err, agentError("Failed to list the pods: %s", err.Error()), getKnownSecrets(asset, target)), nil
	}

	var sb strings.Builder
	fmt.Fprintf(&sb, "Namespaces you may reach: %s\n", strings.Join(pods.Namespaces, ", "))
	fmt.Fprintf(&sb, "Pods in %s", pods.Namespace)
	if pods.ReadOnly {
		sb.WriteString(" (read-only for you: k8s_logs works, k8s_exec does not)")
	}
	sb.WriteString(":\nNAME\tPHASE\tNODE\tCONTAINERS\tCREATED\n")
	for _, pod := range pods.Pods {
		fmt.Fprintf(&sb, "%s\t%s\t%s\t%s\t%s\n", pod.Name, pod.Phase, pod.Node, strings.Join(pod.Containers, ","), pod.CreatedTime)
	}
	if len(pods.Pods) == 0 {
		sb.WriteString("(no pods)\n")
	}
	command.RowCount = int64(len(pods.Pods))
	return c.finish(command, start, nil, &AgentResult{Text: sb.String()}, getKnownSecrets(asset, target)), nil
}

// getDefaultContainer returns the first container of the pod, for a call that names none.
func getDefaultContainer(client *KubernetesClient, namespace string, pod string) (string, error) {
	pods, err := client.GetPods(namespace)
	if err != nil {
		return "", err
	}
	for _, p := range pods {
		if p.Name == pod {
			if len(p.Containers) == 0 {
				return "", fmt.Errorf("the pod: %s has no containers", pod)
			}
			return p.Containers[0], nil
		}
	}
	return "", fmt.Errorf("the pod: %s does not exist in the namespace: %s, call k8s_pods to see the pods", pod, namespace)
}

type kubernetesExecStatus struct {
	Status  string `json:"status"`
	Message string `json:"message"`
	Reason  string `json:"reason"`
	Details struct {
		Causes []struct {
			Reason  string `json:"reason"`
			Message string `json:"message"`
		} `json:"causes"`
	} `json:"details"`
}

// getKubernetesExitCode reads the exit code of a command from the status it ended with.
func getKubernetesExitCode(data []byte) (int, error) {
	var status kubernetesExecStatus
	err := json.Unmarshal(data, &status)
	if err != nil {
		return -1, fmt.Errorf("%s", strings.TrimSpace(string(data)))
	}
	if status.Status == "Success" {
		return 0, nil
	}
	if status.Reason == "NonZeroExitCode" {
		for _, cause := range status.Details.Causes {
			if cause.Reason == "ExitCode" {
				code, err := strconv.Atoi(cause.Message)
				if err == nil {
					return code, nil
				}
			}
		}
	}
	if status.Message == "" {
		status.Message = status.Reason
	}
	return -1, fmt.Errorf("%s", status.Message)
}

// K8sExec runs a command in a container of a Kubernetes asset, with sh -c, without a terminal.
func (c *AgentCaller) K8sExec(assetName string, account string, namespace string, pod string, container string, text string, timeout int) (*AgentResult, error) {
	if c.Token.ReadOnly {
		return agentError("This agent token is read-only, it can not run commands."), nil
	}
	if strings.TrimSpace(text) == "" {
		return agentError("The command is empty."), nil
	}
	pod, container = strings.TrimSpace(pod), strings.TrimSpace(container)
	if !IsKubernetesName(pod) {
		return agentError("The pod is required, call k8s_pods to see the pods."), nil
	}
	if timeout <= 0 {
		timeout = agentDefaultTimeout
	}
	timeout = min(timeout, agentMaxTimeout)

	asset, target, account, namespace, scope, err := c.resolveKubernetes(assetName, account, namespace)
	if err != nil {
		return agentError("%s", err.Error()), nil
	}
	if !scope.CanWrite(namespace) {
		return agentError("You may only read the namespace: %s of the asset: %s, which does not let you run commands in its containers.", namespace, asset.Name), nil
	}
	s, err := c.getSession(asset, account)
	if err != nil {
		return nil, err
	}

	requestText := fmt.Sprintf("create pods/%s/exec -n %s", pod, namespace)
	rule, err := MatchCommandRule(c.User, asset, requestText)
	if err != nil {
		return nil, err
	}
	lineRule, err := matchJobRule(c.User, asset, text)
	if err != nil {
		return nil, err
	}
	rule = MoreSevereRule(rule, lineRule)
	command, res, err := c.checkCommand(asset, s.id, AgentToolK8sExec, rule, fmt.Sprintf("%s\n%s", requestText, text))
	if err != nil || res != nil {
		return res, err
	}
	known := getKnownSecrets(asset, target)

	start := time.Now()
	client, err := NewKubernetesClient(target)
	if err != nil {
		return c.finish(command, start, err, agentError("Failed to connect to the asset: %s: %s", asset.Name, err.Error()), known), nil
	}
	if container == "" {
		container, err = getDefaultContainer(client, namespace, pod)
		if err != nil {
			return c.finish(command, start, err, agentError("%s", err.Error()), known), nil
		}
	}
	exec, err := client.ExecWith(namespace, pod, container, []string{"sh", "-c", text}, KubernetesExecOptions{})
	if err != nil {
		return c.finish(command, start, err, agentError("Failed to run the command in the container: %s", err.Error()), known), nil
	}
	timer := time.AfterFunc(time.Duration(timeout)*time.Second, func() { _ = exec.Close() })
	defer timer.Stop()
	defer exec.Close()

	output := &agentOutput{}
	code := -1
	var runErr error
	for {
		channel, data, err := exec.Read()
		if err != nil {
			if code < 0 && runErr == nil {
				runErr = fmt.Errorf("the connection ended before the command did")
			}
			break
		}
		switch channel {
		case KubernetesChannelStdout, KubernetesChannelStderr:
			_, _ = output.Write(data)
		case KubernetesChannelError:
			code, runErr = getKubernetesExitCode(data)
		}
	}
	if time.Since(start) >= time.Duration(timeout)*time.Second {
		runErr = fmt.Errorf("timed out after %d seconds", timeout)
	}

	out := output.String()
	if out == "" {
		out = "(no output)"
	}
	if runErr != nil {
		return c.finish(command, start, runErr, agentError("%s\n\n%s", runErr.Error(), out), known), nil
	}
	return c.finish(command, start, nil, &AgentResult{Text: fmt.Sprintf("Exit code: %d\n\n%s", code, out)}, known), nil
}

// K8sLogs reads the last lines of the log of a container of a Kubernetes asset.
func (c *AgentCaller) K8sLogs(assetName string, account string, namespace string, pod string, container string, lines int, previous bool) (*AgentResult, error) {
	pod, container = strings.TrimSpace(pod), strings.TrimSpace(container)
	if !IsKubernetesName(pod) {
		return agentError("The pod is required, call k8s_pods to see the pods."), nil
	}
	if lines <= 0 {
		lines = agentLogDefaultLines
	}
	lines = min(lines, agentLogMaxLines)

	asset, target, account, namespace, _, err := c.resolveKubernetes(assetName, account, namespace)
	if err != nil {
		return agentError("%s", err.Error()), nil
	}
	s, err := c.getSession(asset, account)
	if err != nil {
		return nil, err
	}
	text := fmt.Sprintf("get pods/%s/log -n %s", pod, namespace)
	rule, err := MatchCommandRule(c.User, asset, text)
	if err != nil {
		return nil, err
	}
	command, res, err := c.checkCommand(asset, s.id, AgentToolK8sLogs, rule, text)
	if err != nil || res != nil {
		return res, err
	}
	known := getKnownSecrets(asset, target)

	start := time.Now()
	client, err := NewKubernetesClient(target)
	if err != nil {
		return c.finish(command, start, err, agentError("Failed to connect to the asset: %s: %s", asset.Name, err.Error()), known), nil
	}
	if container == "" {
		container, err = getDefaultContainer(client, namespace, pod)
		if err != nil {
			return c.finish(command, start, err, agentError("%s", err.Error()), known), nil
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	body, err := client.GetLogs(ctx, namespace, pod, container, KubernetesLogOptions{TailLines: lines, Previous: previous})
	if err != nil {
		return c.finish(command, start, err, agentError("Failed to read the log: %s", err.Error()), known), nil
	}
	defer body.Close()
	data, err := io.ReadAll(io.LimitReader(body, agentLogMaxBytes))
	if err != nil {
		return c.finish(command, start, err, agentError("Failed to read the log: %s", err.Error()), known), nil
	}

	log := strings.ToValidUTF8(string(data), "�")
	if log == "" {
		log = "(the log is empty)"
	}
	header := fmt.Sprintf("The last %d lines of the log of %s/%s in %s:", lines, pod, container, namespace)
	return c.finish(command, start, nil, &AgentResult{Text: header + "\n\n" + log}, known), nil
}
