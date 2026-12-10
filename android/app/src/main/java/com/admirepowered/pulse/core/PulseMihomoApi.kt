package com.admirepowered.pulse.core

import com.admirepowered.pulse.ui.ConnectionItem
import com.admirepowered.pulse.ui.ProviderKind
import com.admirepowered.pulse.ui.LogItem
import com.admirepowered.pulse.ui.ProviderItem
import com.admirepowered.pulse.ui.ProxyGroupItem
import com.admirepowered.pulse.ui.ProxyItem
import com.admirepowered.pulse.ui.ProxyMode
import com.admirepowered.pulse.ui.RuleItem
import com.admirepowered.pulse.ui.TrafficSnapshot
import java.net.HttpURLConnection
import java.net.Proxy
import java.net.SocketTimeoutException
import java.net.URLEncoder
import java.net.URL
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import java.util.concurrent.Executors
import java.util.concurrent.ThreadFactory
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import org.json.JSONObject

data class MihomoConnectionSnapshot(
    val connections: List<ConnectionItem>,
    val memory: String,
)

object PulseMihomoApi {
    private const val BASE_URL = "http://127.0.0.1:9090"
    private const val DEFAULT_DELAY_URL = "https://www.gstatic.com/generate_204"

    fun proxies(): List<ProxyGroupItem> {
        val json = JSONObject(request("GET", "/proxies"))
        val proxies = json.getJSONObject("proxies")
        val result = mutableListOf<ProxyGroupItem>()
        val names = proxies.keys()
        while (names.hasNext()) {
            val groupName = names.next()
            val group = proxies.getJSONObject(groupName)
            val all = group.optJSONArray("all") ?: continue
            val selected = group.optString("now")
            val proxyItems = buildList {
                for (index in 0 until all.length()) {
                    val name = all.getString(index)
                    add(
                        ProxyItem(
                            id = "$groupName|$name",
                            name = name,
                            group = groupName,
                            delayMs = delayFor(proxies.optJSONObject(name)),
                            selected = name == selected,
                        ),
                    )
                }
            }
            result += ProxyGroupItem(
                name = groupName,
                type = group.optString("type", "Selector"),
                selectedName = selected,
                proxies = proxyItems,
            )
        }
        return result
    }

    fun selectProxy(id: String) {
        val parts = id.split("|", limit = 2)
        require(parts.size == 2) { "节点标识无效" }
        val group = encodePathSegment(parts[0])
        val body = JSONObject().put("name", parts[1]).toString()
        request("PUT", "/proxies/$group", body)
    }

    fun testProxyDelays(
        proxies: List<ProxyItem>,
        url: String = DEFAULT_DELAY_URL,
        onProgress: ((completed: Int, total: Int) -> Unit)? = null,
    ): Int {
        val names = proxies
            .map { it.name }
            .filterNot { it in builtinProxyNames }
            .distinct()
        if (names.isEmpty()) return 0
        val effectiveUrl = url.trim().ifBlank { DEFAULT_DELAY_URL }
        val target = URLEncoder.encode(effectiveUrl, Charsets.UTF_8.name())
        val measured = AtomicInteger(0)
        val completed = AtomicInteger(0)
        val total = names.size
        val futures = names.map { name ->
            delayTestExecutor.submit {
                try {
                    val proxy = encodePathSegment(name)
                    runCatching {
                        request(
                            method = "GET",
                            path = "/proxies/$proxy/delay?timeout=$DELAY_TIMEOUT_MS&url=$target",
                            readTimeoutMs = DELAY_READ_TIMEOUT_MS,
                        )
                        measured.incrementAndGet()
                    }
                } finally {
                    val done = completed.incrementAndGet()
                    onProgress?.invoke(done, total)
                }
            }
        }
        futures.forEach { future ->
            runCatching { future.get(DELAY_READ_TIMEOUT_MS + 3_000L, TimeUnit.MILLISECONDS) }
        }
        return measured.get()
    }

    fun testProxyDelay(proxy: ProxyItem, url: String = DEFAULT_DELAY_URL) {
        require(proxy.name !in builtinProxyNames) { "内置节点无需测速" }
        val name = encodePathSegment(proxy.name)
        val effectiveUrl = url.trim().ifBlank { DEFAULT_DELAY_URL }
        val target = URLEncoder.encode(effectiveUrl, Charsets.UTF_8.name())
        request(
            method = "GET",
            path = "/proxies/$name/delay?timeout=$DELAY_TIMEOUT_MS&url=$target",
            readTimeoutMs = DELAY_READ_TIMEOUT_MS,
        )
    }

    fun setMode(mode: ProxyMode) {
        val mihomoMode = when (mode) {
            ProxyMode.Rule -> "rule"
            ProxyMode.Global -> "global"
            ProxyMode.Direct -> "direct"
        }
        PulseCoreBridge.setMode(mihomoMode).getOrThrow()
    }

    fun version(): String {
        val json = JSONObject(request("GET", "/version"))
        return json.optString("version")
            .ifBlank { json.optString("meta") }
            .ifBlank { "未知版本" }
    }

    fun connections(): List<ConnectionItem> {
        return connectionSnapshot().connections
    }

    fun connectionSnapshot(): MihomoConnectionSnapshot {
        val json = JSONObject(request("GET", "/connections"))
        return MihomoConnectionSnapshot(
            connections = parseConnections(json),
            memory = formatBytes(json.optLong("memory")),
        )
    }

    fun memory(): String {
        val connection = URL("$BASE_URL/memory").openConnection(Proxy.NO_PROXY) as HttpURLConnection
        connection.connectTimeout = 2_500
        connection.readTimeout = 3_500
        connection.requestMethod = "GET"
        val code = connection.responseCode
        if (code !in 200..299) {
            val text = connection.errorStream?.bufferedReader(Charsets.UTF_8)?.use { it.readText() }.orEmpty()
            connection.disconnect()
            throw IllegalStateException("mihomo API GET /memory 返回 $code: $text")
        }
        try {
            connection.inputStream.bufferedReader(Charsets.UTF_8).use { reader ->
                val first = reader.readLine()
                val second = runCatching { reader.readLine() }.getOrNull()
                return formatBytes(memoryBytes(second) ?: memoryBytes(first) ?: 0L)
            }
        } finally {
            connection.disconnect()
        }
    }

    private fun parseConnections(json: JSONObject): List<ConnectionItem> {
        val connections = json.optJSONArray("connections") ?: return emptyList()
        return buildList {
            for (index in 0 until connections.length()) {
                val connection = connections.getJSONObject(index)
                val metadata = connection.optJSONObject("metadata")
                val host = metadata?.optString("host")?.takeIf { it.isNotBlank() }
                    ?: metadata?.optString("destinationIP")?.takeIf { it.isNotBlank() }
                    ?: connection.optString("id")
                add(
                    run {
                        val downloadBytes = connection.optLong("download")
                        val uploadBytes = connection.optLong("upload")
                        ConnectionItem(
                            id = connection.optString("id", "$index"),
                            host = host,
                            rule = connection.optString("rule", "-"),
                            download = formatBytes(downloadBytes),
                            upload = formatBytes(uploadBytes),
                            destinationIp = metadata?.optString("destinationIP").orEmpty(),
                            source = sourceAddress(metadata),
                            network = metadata?.optString("network").orEmpty(),
                            connectionType = metadata?.optString("type").orEmpty(),
                            process = metadata?.optString("process").orEmpty()
                                .ifBlank { metadata?.optString("processPath").orEmpty() },
                            chains = connection.optJSONArray("chains")?.let { chains ->
                                buildList {
                                    for (chainIndex in 0 until chains.length()) {
                                        chains.optString(chainIndex).takeIf { it.isNotBlank() }?.let(::add)
                                    }
                                }.joinToString(" / ")
                            }.orEmpty(),
                            rulePayload = connection.optString("rulePayload"),
                            start = connection.optString("start"),
                            downloadBytes = downloadBytes,
                            uploadBytes = uploadBytes,
                        )
                    },
                )
            }
        }
    }

    fun closeConnection(id: String) {
        val encoded = encodePathSegment(id)
        request("DELETE", "/connections/$encoded")
    }

    fun closeAllConnections() {
        request("DELETE", "/connections")
    }

    fun rules(): List<RuleItem> {
        val json = JSONObject(request("GET", "/rules"))
        val rules = json.optJSONArray("rules") ?: return emptyList()
        return buildList {
            for (index in 0 until rules.length()) {
                val rule = rules.getJSONObject(index)
                add(
                    RuleItem(
                        type = rule.optString("type"),
                        payload = rule.optString("payload"),
                        proxy = rule.optString("proxy"),
                    ),
                )
            }
        }
    }

    fun providers(): List<ProviderItem> {
        val proxyFuture = apiExecutor.submit<List<ProviderItem>> { proxyProviders() }
        val ruleFuture = apiExecutor.submit<List<ProviderItem>> { ruleProviders() }
        val proxyRows = proxyFuture.get(8_000L, TimeUnit.MILLISECONDS)
        val ruleRows = runCatching { ruleFuture.get(8_000L, TimeUnit.MILLISECONDS) }.getOrDefault(emptyList())
        return proxyRows + ruleRows
    }

    private fun proxyProviders(): List<ProviderItem> {
        val json = JSONObject(request("GET", "/providers/proxies"))
        val providers = json.optJSONObject("providers") ?: return emptyList()
        val rows = mutableListOf<ProviderItem>()
        val names = providers.keys()
        while (names.hasNext()) {
            val key = names.next()
            val provider = providers.getJSONObject(key)
            rows += ProviderItem(
                name = provider.optString("name").ifBlank { key },
                kind = ProviderKind.Proxy,
                vehicle = provider.optString("vehicleType"),
                updatedAt = formatProviderUpdatedAt(provider.optString("updatedAt")),
                count = provider.optJSONArray("proxies")?.length() ?: 0,
            )
        }
        return rows
    }

    private fun ruleProviders(): List<ProviderItem> {
        val json = runCatching { JSONObject(request("GET", "/providers/rules")) }.getOrNull()
            ?: return emptyList()
        val providers = json.optJSONObject("providers") ?: return emptyList()
        val rows = mutableListOf<ProviderItem>()
        val names = providers.keys()
        while (names.hasNext()) {
            val key = names.next()
            val provider = providers.getJSONObject(key)
            rows += ProviderItem(
                name = provider.optString("name").ifBlank { key },
                kind = ProviderKind.Rule,
                vehicle = provider.optString("vehicleType"),
                updatedAt = formatProviderUpdatedAt(provider.optString("updatedAt")),
                count = provider.optInt("ruleCount").takeIf { it > 0 }
                    ?: provider.optJSONArray("rules")?.length()
                    ?: 0,
            )
        }
        return rows
    }

    fun updateProvider(name: String, kind: ProviderKind = ProviderKind.Proxy) {
        val encoded = encodePathSegment(name)
        val path = when (kind) {
            ProviderKind.Proxy -> "/providers/proxies/$encoded"
            ProviderKind.Rule -> "/providers/rules/$encoded"
        }
        request("PUT", path)
    }

    fun traffic(): TrafficSnapshot {
        val connection = URL("$BASE_URL/traffic").openConnection(Proxy.NO_PROXY) as HttpURLConnection
        connection.connectTimeout = 2_500
        connection.readTimeout = 5_000
        connection.requestMethod = "GET"
        try {
            val code = connection.responseCode
            if (code !in 200..299) {
                val text = connection.errorStream?.bufferedReader(Charsets.UTF_8)?.use { it.readText() }.orEmpty()
                throw IllegalStateException("mihomo API GET /traffic 返回 $code: $text")
            }
            val line = connection.inputStream.bufferedReader(Charsets.UTF_8).use { it.readLine() }
            val json = JSONObject(line.orEmpty())
            val downloadSpeed = json.optLong("down")
            val uploadSpeed = json.optLong("up")
            return TrafficSnapshot(
                downloadTotal = formatBytes(json.optLong("downloadTotal")),
                uploadTotal = formatBytes(json.optLong("uploadTotal")),
                downloadSpeed = "${formatBytes(downloadSpeed)}/s",
                uploadSpeed = "${formatBytes(uploadSpeed)}/s",
                downloadSpeedBytes = downloadSpeed,
                uploadSpeedBytes = uploadSpeed,
            )
        } finally {
            connection.disconnect()
        }
    }

    fun logs(level: String = "debug", limit: Int = 80): List<LogItem> {
        val encodedLevel = URLEncoder.encode(level, Charsets.UTF_8.name())
        val connection = URL("$BASE_URL/logs?level=$encodedLevel").openConnection(Proxy.NO_PROXY) as HttpURLConnection
        connection.connectTimeout = 2_500
        connection.readTimeout = 1_200
        connection.requestMethod = "GET"
        val code = connection.responseCode
        if (code !in 200..299) {
            val text = connection.errorStream?.bufferedReader(Charsets.UTF_8)?.use { it.readText() }.orEmpty()
            connection.disconnect()
            throw IllegalStateException("mihomo API GET /logs 返回 $code: $text")
        }
        val formatter = SimpleDateFormat("MM-dd HH:mm:ss", Locale.getDefault())
        val rows = mutableListOf<LogItem>()
        try {
            connection.inputStream.bufferedReader(Charsets.UTF_8).use { reader ->
                while (rows.size < limit) {
                    val line = try {
                        reader.readLine()
                    } catch (_: SocketTimeoutException) {
                        null
                    } ?: break
                    val json = runCatching { JSONObject(line) }.getOrNull() ?: continue
                    val logLevel = json.optString("type")
                        .ifBlank { json.optString("level") }
                        .ifBlank { "INFO" }
                        .uppercase(Locale.getDefault())
                    val message = json.optString("payload")
                        .ifBlank { json.optString("message") }
                    if (message.isBlank()) continue
                    rows += LogItem(
                        time = formatter.format(Date()),
                        level = "MIHOMO-$logLevel",
                        message = message,
                        source = "mihomo",
                    )
                }
            }
        } finally {
            connection.disconnect()
        }
        return rows.asReversed()
    }

    private fun delayFor(proxy: JSONObject?): Int? {
        val history = proxy?.optJSONArray("history") ?: return null
        if (history.length() == 0) return null
        val entry = history.optJSONObject(history.length() - 1) ?: return null
        if (!entry.has("delay")) return null
        val delay = entry.optInt("delay", 0)
        // Mihomo records delay=0 when a latency test times out or fails.
        return if (delay > 0) delay else -1
    }

    private fun sourceAddress(metadata: JSONObject?): String {
        metadata ?: return ""
        val sourceIp = metadata.optString("sourceIP")
        val sourcePort = metadata.optString("sourcePort")
        return listOf(sourceIp, sourcePort)
            .filter { it.isNotBlank() && it != "0" }
            .joinToString(":")
    }

    private fun memoryBytes(line: String?): Long? {
        val json = runCatching { JSONObject(line.orEmpty()) }.getOrNull() ?: return null
        return listOf(
            json.optLong("inuse"),
            json.optLong("inUse"),
            json.optLong("memory"),
            json.optLong("usage"),
        ).firstOrNull { it > 0 }
    }

    private fun formatProviderUpdatedAt(raw: String): String {
        val value = raw.trim()
        if (value.isBlank() || value.startsWith("0001-01-01")) return "未更新"
        val normalized = value.replace(Regex("""\.(\d{1,9})Z$""")) { match ->
            val millis = match.groupValues[1].padEnd(3, '0').take(3)
            ".$millis" + "Z"
        }
        val patterns = listOf(
            "yyyy-MM-dd'T'HH:mm:ss.SSS'Z'",
            "yyyy-MM-dd'T'HH:mm:ss'Z'",
            "yyyy-MM-dd HH:mm:ss",
        )
        for (pattern in patterns) {
            val parser = SimpleDateFormat(pattern, Locale.US)
            if (pattern.contains("'Z'")) {
                parser.timeZone = TimeZone.getTimeZone("UTC")
            }
            val date = runCatching { parser.parse(normalized) }.getOrNull() ?: continue
            return SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.getDefault()).format(date)
        }
        return value
    }

    private fun formatBytes(value: Long): String {
        val units = arrayOf("B", "KB", "MB", "GB", "TB")
        var size = value.toDouble()
        var index = 0
        while (size >= 1024 && index < units.lastIndex) {
            size /= 1024
            index++
        }
        return if (index == 0) {
            "${size.toLong()} ${units[index]}"
        } else {
            "%.1f %s".format(size, units[index])
        }
    }

    private fun encodePathSegment(value: String): String {
        return URLEncoder.encode(value, Charsets.UTF_8.name()).replace("+", "%20")
    }

    private fun request(
        method: String,
        path: String,
        body: String? = null,
        readTimeoutMs: Int = 5_000,
    ): String {
        val connection = URL(BASE_URL + path).openConnection(Proxy.NO_PROXY) as HttpURLConnection
        try {
            connection.connectTimeout = 2_500
            connection.readTimeout = readTimeoutMs
            connection.requestMethod = method
            connection.setRequestProperty("Content-Type", "application/json")
            if (body != null) {
                connection.doOutput = true
                connection.outputStream.use { it.write(body.toByteArray(Charsets.UTF_8)) }
            }
            val code = connection.responseCode
            val stream = if (code in 200..299) connection.inputStream else connection.errorStream
            val text = stream?.bufferedReader(Charsets.UTF_8)?.use { it.readText() }.orEmpty()
            if (code !in 200..299) {
                throw IllegalStateException("mihomo API $method $path 返回 $code: $text")
            }
            return text
        } finally {
            connection.disconnect()
        }
    }

    private const val DELAY_TIMEOUT_MS = 5_000
    private const val DELAY_READ_TIMEOUT_MS = 8_000
    private const val DELAY_TEST_CONCURRENCY = 12
    private val builtinProxyNames = setOf("DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE")

    private fun daemonThreadFactory(prefix: String): ThreadFactory {
        val seq = AtomicInteger(1)
        return ThreadFactory { runnable ->
            Thread(runnable, "$prefix-${seq.getAndIncrement()}").apply { isDaemon = true }
        }
    }

    private val delayTestExecutor = Executors.newFixedThreadPool(
        DELAY_TEST_CONCURRENCY,
        daemonThreadFactory("pulse-delay-test"),
    )
    private val apiExecutor = Executors.newFixedThreadPool(
        4,
        daemonThreadFactory("pulse-api"),
    )
}
