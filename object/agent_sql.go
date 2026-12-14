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
	"regexp"
	"slices"
	"strings"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
)

// The classes of the statements of an agent, from the least to the most harmful.
const (
	SqlClassRead        = "read"
	SqlClassWrite       = "write"
	SqlClassSchema      = "schema"
	SqlClassDestructive = "destructive"
)

const (
	agentSqlDefaultRows    = 100
	agentSqlDefaultTimeout = 60
	agentSqlMaxTimeout     = 600
	agentSqlMaxStatements  = 50
	agentSqlMaxCellRunes   = 500
)

var (
	sqlReadKeywords = []string{
		"SELECT", "SHOW", "DESCRIBE", "DESC", "EXPLAIN", "VALUES", "TABLE", "USE", "BEGIN", "START", "COMMIT", "ROLLBACK",
		"SAVEPOINT", "RELEASE", "EXISTS", "CHECK", "HELP", "LIST", "PRAGMA", "WAITFOR",
	}
	sqlSchemaKeywords = []string{
		"CREATE", "ALTER", "RENAME", "GRANT", "REVOKE", "COMMENT", "ANALYZE", "VACUUM", "REINDEX", "CLUSTER", "OPTIMIZE",
		"REFRESH", "FLUSH", "SYSTEM", "ATTACH", "DETACH", "INSTALL", "UNINSTALL", "AUDIT", "NOAUDIT", "DENY", "RESET", "DISCARD",
	}
	sqlDestructiveKeywords = []string{"DROP", "TRUNCATE", "SHUTDOWN", "KILL", "PURGE", "FLASHBACK"}
	// words that make a query that reads into one that writes
	sqlWritingWords = []string{"INSERT", "UPDATE", "DELETE", "MERGE", "UPSERT", "INTO", "COPY"}

	sqlWordPattern = regexp.MustCompile(`[A-Za-z_][A-Za-z0-9_$]*`)
	// a WHERE that holds for every row, like WHERE 1=1 or WHERE TRUE
	sqlTrivialWherePattern = regexp.MustCompile(`(?i)\bWHERE\s+(\(?\s*(1\s*=\s*1|'1'\s*=\s*'1'|TRUE|1|NOT\s+FALSE)\s*\)?)\s*($|;|\bLIMIT\b|\bORDER\b|\bRETURNING\b|\bOR\b)`)
	sqlAlterDropPattern    = regexp.MustCompile(`(?i)^\s*ALTER\s+TABLE\b.*\b(DROP|TRUNCATE)\b`)
)

// getSqlCode returns the code of a statement with its strings, quoted names and comments blanked
// out, so that a WHERE in a string is not taken for the WHERE of the statement.
func getSqlCode(statement string, protocol string) string {
	statement = NormalizeSqlStatement(statement, protocol)
	s := &sqlScanner{text: statement, protocol: protocol}
	var sb strings.Builder
	for s.pos < len(statement) {
		kind, end := s.next()
		if kind == sqlTokenCode {
			sb.WriteString(statement[s.pos:end])
		} else {
			sb.WriteString(" ? ")
		}
		s.pos = end
	}
	return sb.String()
}

func getSqlWords(code string) []string {
	words := sqlWordPattern.FindAllString(code, -1)
	for i, word := range words {
		words[i] = strings.ToUpper(word)
	}
	return words
}

// ClassifyAgentStatement tells whether a statement only reads, changes data, changes the schema or
// destroys data at once, like DROP, TRUNCATE or an UPDATE or DELETE of every row.
func ClassifyAgentStatement(statement string, protocol string) string {
	switch protocol {
	case ProtocolRedis:
		return classifyRedisCommand(statement)
	case ProtocolMongodb:
		return classifyMongoStatement(statement)
	}

	code := getSqlCode(statement, protocol)
	words := getSqlWords(code)
	if len(words) == 0 {
		return SqlClassRead
	}
	keyword := words[0]
	if keyword == "EXPLAIN" && slices.Contains(words, "ANALYZE") {
		// EXPLAIN ANALYZE runs the statement it explains
		rest := words[1:]
		for len(rest) > 0 && (rest[0] == "ANALYZE" || rest[0] == "VERBOSE" || rest[0] == "FORMAT") {
			rest = rest[1:]
		}
		if len(rest) > 0 {
			keyword = rest[0]
		}
	}

	switch {
	case slices.Contains(sqlDestructiveKeywords, keyword):
		return SqlClassDestructive
	case keyword == "UPDATE" || keyword == "DELETE":
		if !slices.Contains(words, "WHERE") || sqlTrivialWherePattern.MatchString(code) {
			return SqlClassDestructive
		}
		return SqlClassWrite
	case keyword == "ALTER" && sqlAlterDropPattern.MatchString(code):
		return SqlClassDestructive
	case keyword == "SET":
		if slices.Contains(words, "GLOBAL") || slices.Contains(words, "PERSIST") || slices.Contains(words, "PERSIST_ONLY") {
			return SqlClassSchema
		}
		return SqlClassRead
	case keyword == "SELECT" || keyword == "WITH" || keyword == "EXPLAIN":
		for i, word := range words {
			if i == 0 || word == "UPDATE" && words[i-1] == "FOR" {
				continue
			}
			if slices.Contains(sqlWritingWords, word) || word == "OUTFILE" || word == "DUMPFILE" {
				if word == "DELETE" || word == "UPDATE" {
					if !slices.Contains(words, "WHERE") {
						return SqlClassDestructive
					}
				}
				return SqlClassWrite
			}
		}
		return SqlClassRead
	case slices.Contains(sqlReadKeywords, keyword):
		return SqlClassRead
	case slices.Contains(sqlSchemaKeywords, keyword):
		return SqlClassSchema
	}
	return SqlClassWrite
}

var (
	redisReadCommands = []string{
		"GET", "MGET", "GETRANGE", "STRLEN", "EXISTS", "TTL", "PTTL", "EXPIRETIME", "PEXPIRETIME", "TYPE", "KEYS", "SCAN",
		"HGET", "HMGET", "HGETALL", "HKEYS", "HVALS", "HLEN", "HEXISTS", "HSCAN", "HSTRLEN", "HRANDFIELD",
		"LRANGE", "LLEN", "LINDEX", "LPOS", "SMEMBERS", "SISMEMBER", "SMISMEMBER", "SCARD", "SSCAN", "SRANDMEMBER", "SINTER", "SINTERCARD", "SUNION", "SDIFF",
		"ZRANGE", "ZRANGEBYSCORE", "ZREVRANGE", "ZREVRANGEBYSCORE", "ZRANGEBYLEX", "ZREVRANGEBYLEX", "ZCARD", "ZSCORE", "ZMSCORE", "ZRANK", "ZREVRANK",
		"ZCOUNT", "ZLEXCOUNT", "ZSCAN", "ZRANDMEMBER", "ZINTER", "ZUNION", "ZDIFF",
		"XRANGE", "XREVRANGE", "XLEN", "XINFO", "XPENDING", "GEOPOS", "GEODIST", "GEOHASH", "GEOSEARCH", "GEORADIUS_RO", "GEORADIUSBYMEMBER_RO",
		"PFCOUNT", "BITCOUNT", "BITPOS", "GETBIT", "DBSIZE", "INFO", "PING", "ECHO", "TIME", "SELECT", "MEMORY", "OBJECT", "DUMP", "RANDOMKEY",
		"LASTSAVE", "ROLE", "COMMAND", "LOLWUT", "SLOWLOG", "LATENCY", "TOUCH", "JSON.GET", "JSON.MGET", "JSON.TYPE", "JSON.STRLEN", "JSON.ARRLEN", "JSON.OBJKEYS",
		"FT.SEARCH", "FT.INFO", "FT._LIST", "FT.AGGREGATE", "TS.GET", "TS.RANGE", "TS.MRANGE", "TS.INFO",
	}
	redisSchemaCommands      = []string{"CONFIG", "MODULE", "ACL", "CLUSTER", "SCRIPT", "FUNCTION", "BGSAVE", "SAVE", "BGREWRITEAOF", "SWAPDB", "MIGRATE", "MOVE", "CLIENT"}
	redisDestructiveCommands = []string{"FLUSHALL", "FLUSHDB", "SHUTDOWN", "DEBUG", "SLAVEOF", "REPLICAOF", "FAILOVER"}
	// subcommands that only read, of the commands that also change the server
	redisReadSubcommands = []string{"GET", "LIST", "INFO", "GETNAME", "ID", "WHOAMI", "USERS", "CAT", "LOG", "NODES", "SLOTS", "SHARDS", "MYID", "EXISTS", "STATS", "DUMP", "KEYSLOT", "COUNTKEYSINSLOT"}
)

func classifyRedisCommand(statement string) string {
	fields := strings.Fields(statement)
	if len(fields) == 0 {
		return SqlClassRead
	}
	name := strings.ToUpper(strings.Trim(fields[0], `"'`))
	sub := ""
	if len(fields) > 1 {
		sub = strings.ToUpper(strings.Trim(fields[1], `"'`))
	}
	switch {
	case slices.Contains(redisDestructiveCommands, name):
		return SqlClassDestructive
	case (name == "SCRIPT" || name == "FUNCTION") && sub == "FLUSH", name == "CLIENT" && sub == "KILL":
		return SqlClassDestructive
	case slices.Contains(redisSchemaCommands, name):
		if slices.Contains(redisReadSubcommands, sub) {
			return SqlClassRead
		}
		return SqlClassSchema
	case slices.Contains(redisReadCommands, name):
		return SqlClassRead
	}
	return SqlClassWrite
}

var (
	mongoReadMethods = []string{
		"find", "findOne", "countDocuments", "estimatedDocumentCount", "count", "distinct", "getIndexes", "stats", "dataSize",
		"totalSize", "storageSize", "totalIndexSize", "isCapped", "getName", "exists", "explain", "getCollectionNames", "getCollectionInfos",
		"listCollections", "serverStatus", "version", "hostInfo", "getName", "getUsers", "getUser", "getRoles", "currentOp", "watch",
	}
	mongoSchemaMethods = []string{
		"createCollection", "createIndex", "createIndexes", "ensureIndex", "dropIndex", "dropIndexes", "renameCollection",
		"createView", "createUser", "updateUser", "dropUser", "dropAllUsers", "grantRolesToUser", "revokeRolesFromUser", "createRole", "dropRole",
		"runCommand", "adminCommand", "setProfilingLevel", "hideIndex", "unhideIndex",
	}
	mongoDestructiveMethods = []string{"drop", "dropDatabase", "shutdownServer", "fsyncLock", "killOp"}
	// the methods that change every document when their filter is empty
	mongoFilterMethods = []string{"deleteMany", "remove", "updateMany", "update", "findOneAndDelete"}
)

func isEmptyMongoFilter(args []interface{}) bool {
	if len(args) == 0 {
		return true
	}
	doc, ok := args[0].(bson.D)
	return ok && len(doc) == 0
}

func classifyMongoStatement(statement string) string {
	call, err := ParseMongoStatement(statement)
	if err != nil {
		return SqlClassWrite
	}
	if call.show != "" || call.use != "" || call.db {
		return SqlClassRead
	}

	method := call.method
	switch {
	case slices.Contains(mongoDestructiveMethods, method):
		return SqlClassDestructive
	case slices.Contains(mongoFilterMethods, method):
		if method != "findOneAndDelete" && isEmptyMongoFilter(call.args) {
			return SqlClassDestructive
		}
		return SqlClassWrite
	case method == "aggregate":
		if strings.Contains(statement, "$out") || strings.Contains(statement, "$merge") {
			return SqlClassWrite
		}
		return SqlClassRead
	case slices.Contains(mongoSchemaMethods, method):
		return SqlClassSchema
	case slices.Contains(mongoReadMethods, method):
		return SqlClassRead
	}
	return SqlClassWrite
}

var agentSqlClassNames = map[string]string{
	SqlClassWrite:       "AI agent statement that changes data",
	SqlClassSchema:      "AI agent statement that changes the schema",
	SqlClassDestructive: "AI agent statement that destroys data",
}

// getSqlPolicyRule returns the rule the token sets for the class of a statement, nil when the
// statement may run without one.
func (c *AgentCaller) getSqlPolicyRule(asset *Asset, class string) *CommandRule {
	if class == SqlClassRead {
		return nil
	}
	action := ""
	switch class {
	case SqlClassWrite:
		action = c.Token.SqlWrite
		if action == "" {
			action = AgentSqlReview
		}
	case SqlClassSchema:
		action = c.Token.SqlSchema
		if action == "" {
			action = AgentSqlReview
		}
	case SqlClassDestructive:
		action = c.Token.SqlDestructive
		if action == "" {
			action = AgentSqlBlock
		}
	}
	name := agentSqlClassNames[class]
	if c.Token.ReadOnly {
		action = AgentSqlBlock
		name = "Read-only agent token"
	}
	if action == AgentSqlAllow {
		return nil
	}
	ruleAction := CommandActionReview
	if action == AgentSqlBlock {
		ruleAction = CommandActionBlock
	}
	return &CommandRule{Owner: asset.Owner, Name: "builtin-agent-sql-" + class, DisplayName: name, Action: ruleAction, IsEnabled: true}
}

func formatAgentCell(value *string) string {
	if value == nil {
		return "NULL"
	}
	text := strings.NewReplacer("\t", `\t`, "\r", `\r`, "\n", `\n`).Replace(*value)
	return truncateRunes(text, agentSqlMaxCellRunes)
}

// formatAgentSqlResults writes the results of a statement as tab-separated rows, at most maxRows of each.
func formatAgentSqlResults(results []*SqlResult, maxRows int) string {
	var sb strings.Builder
	for i, result := range results {
		if i > 0 {
			sb.WriteString("\n")
		}
		if result.Error != "" {
			sb.WriteString("Error: " + result.Error + "\n")
			continue
		}
		if result.Columns == nil {
			fmt.Fprintf(&sb, "%d rows affected\n", result.RowCount)
			continue
		}

		names := []string{}
		for _, column := range result.Columns {
			names = append(names, column.Name)
		}
		sb.WriteString(strings.Join(names, "\t") + "\n")
		for j, row := range result.Rows {
			if j >= maxRows {
				break
			}
			cells := []string{}
			for _, value := range row {
				cells = append(cells, formatAgentCell(value))
			}
			sb.WriteString(strings.Join(cells, "\t") + "\n")
		}
		shown := min(len(result.Rows), maxRows)
		switch {
		case int64(shown) < result.RowCount || result.Truncated:
			fmt.Fprintf(&sb, "(%d rows, the first %d shown; add a LIMIT or a WHERE to see others)\n", result.RowCount, shown)
		default:
			fmt.Fprintf(&sb, "(%d rows)\n", result.RowCount)
		}
	}
	return sb.String()
}

// SqlQuery runs SQL statements, Redis commands or MongoDB shell calls on a database asset, each
// checked against the command rules and the SQL policy of the token, and recorded on its own.
func (c *AgentCaller) SqlQuery(assetName string, account string, database string, text string, maxRows int, timeout int) (*AgentResult, error) {
	if strings.TrimSpace(text) == "" {
		return agentError("The statement is empty."), nil
	}
	if maxRows <= 0 {
		maxRows = agentSqlDefaultRows
	}
	maxRows = min(maxRows, SqlMaxRows)
	if timeout <= 0 {
		timeout = agentSqlDefaultTimeout
	}
	timeout = min(timeout, agentSqlMaxTimeout)

	asset, target, account, err := c.resolveAssetOf(assetName, account, "", agentKindDatabase)
	if err != nil {
		return agentError("%s", err.Error()), nil
	}
	statements := SplitDatabaseStatements(text, asset.Protocol)
	if len(statements) == 0 {
		return agentError("The statement is empty."), nil
	}
	if len(statements) > agentSqlMaxStatements {
		return agentError("Run at most %d statements at a time.", agentSqlMaxStatements), nil
	}
	s, err := c.getSession(asset, account)
	if err != nil {
		return nil, err
	}
	known := getKnownSecrets(asset, target)

	client, err := DialDatabase(target)
	if err != nil {
		return agentError("Failed to connect to the database of the asset: %s: %s", asset.Name, err.Error()), nil
	}
	defer client.Close()
	killer := time.AfterFunc(time.Duration(timeout)*time.Second, client.Kill)
	defer killer.Stop()

	outputs := []string{}
	database = strings.TrimSpace(database)
	if database != "" && database != client.Database {
		useStatement := client.GetUseStatement(database)
		rule, err := MatchStatementRule(c.User, asset, useStatement)
		if err != nil {
			return nil, err
		}
		command, res, err := c.checkCommand(asset, s.id, AgentToolSqlQuery, rule, useStatement)
		if err != nil || res != nil {
			return res, err
		}
		start := time.Now()
		err = client.UseDatabase(database)
		if err != nil {
			res = c.finish(command, start, err, agentError("Failed to use the database: %s: %s", database, err.Error()), known)
			return res, nil
		}
		c.finish(command, start, nil, &AgentResult{Text: "Database changed to " + database}, known)
	}

	for i, statement := range statements {
		class := ClassifyAgentStatement(statement, asset.Protocol)
		rule, err := MatchStatementRule(c.User, asset, statement)
		if err != nil {
			return nil, err
		}
		rule = MoreSevereRule(rule, c.getSqlPolicyRule(asset, class))
		command, res, err := c.checkCommand(asset, s.id, AgentToolSqlQuery, rule, statement)
		if err != nil {
			return nil, err
		}
		header := fmt.Sprintf("-- statement %d (%s): %s", i+1, class, truncateRunes(strings.Join(strings.Fields(statement), " "), 200))
		if res != nil {
			if i > 0 {
				res.Text = fmt.Sprintf("The statements before statement %d ran, the others did not.\n\n%s\n%s", i+1, strings.Join(outputs, "\n"), res.Text)
			}
			return res, nil
		}

		start := time.Now()
		results := client.Execute(statement)
		var runErr error
		for _, result := range results {
			command.RowCount += result.RowCount
			if result.Error != "" && runErr == nil {
				runErr = fmt.Errorf("%s", result.Error)
			}
		}
		res = c.finish(command, start, runErr, &AgentResult{Text: header + "\n" + formatAgentSqlResults(results, maxRows), IsError: runErr != nil}, known)
		outputs = append(outputs, res.Text)
		if runErr != nil {
			if i+1 < len(statements) {
				outputs = append(outputs, fmt.Sprintf("Stopped at the error, the %d statements after it did not run.", len(statements)-i-1))
			}
			return &AgentResult{Text: strings.Join(outputs, "\n"), IsError: true}, nil
		}
	}
	if client.Database != "" {
		outputs = append(outputs, "Current database: "+client.Database)
	}
	return &AgentResult{Text: strings.Join(outputs, "\n")}, nil
}
