package com.admirepowered.pulse.core

import android.content.Context
import java.io.File
import java.net.HttpURLConnection
import java.net.Proxy
import java.net.URL
import java.util.Collections
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicInteger

data class PulseExternalResourceStatus(
    val name: String,
    val path: String,
    val exists: Boolean,
    val sizeBytes: Long,
    val updatedAt: Long,
)

data class PulseExternalResourceUpdateResult(
    val updated: Int,
    val total: Int,
    val failures: List<String>,
)

object PulseExternalResourceStore {
    private const val BUNDLED_ASSET_DIR = "geodata"

    private val resources = listOf(
        ExternalResource(
            name = "Country.mmdb",
            url = "https://github.com/Dreamacro/maxmind-geoip/releases/latest/download/Country.mmdb",
        ),
        ExternalResource(
            name = "GeoSite.dat",
            url = "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geosite.dat",
        ),
        ExternalResource(
            name = "geoip.metadb",
            url = "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geoip.metadb",
        ),
    )

    /**
     * Copies bundled GeoSite.dat / geoip.metadb from APK assets into filesDir when missing or empty.
     * Runs extractions in parallel so first-boot initialization is fast.
     */
    @Synchronized
    fun ensureBundled(context: Context): Int {
        val missing = resources.filter { resource ->
            val target = File(context.filesDir, resource.name)
            !(target.exists() && target.isFile && target.length() > 0)
        }
        if (missing.isEmpty()) return 0

        val extracted = AtomicInteger(0)
        val executor = Executors.newFixedThreadPool(missing.size.coerceAtLeast(1))
        try {
            val futures = missing.map { resource ->
                executor.submit {
                    val target = File(context.filesDir, resource.name)
                    runCatching {
                        extractBundledAsset(context, resource.name, target)
                    }.onSuccess { copied ->
                        if (copied) {
                            extracted.incrementAndGet()
                            PulseLogStore.info(context, "已从内置资源释放 ${resource.name}")
                        }
                    }.onFailure { error ->
                        PulseLogStore.warn(context, "内置资源 ${resource.name} 不可用: ${error.message}")
                    }
                }
            }
            futures.forEach { runCatching { it.get() } }
        } finally {
            executor.shutdownNow()
        }
        return extracted.get()
    }

    fun update(context: Context, useProxy: Boolean = false): PulseExternalResourceUpdateResult {
        val updated = AtomicInteger(0)
        val failures = Collections.synchronizedList(mutableListOf<String>())
        val executor = Executors.newFixedThreadPool(resources.size.coerceAtLeast(1))
        try {
            val futures = resources.map { resource ->
                executor.submit {
                    val target = File(context.filesDir, resource.name)
                    runCatching {
                        download(context, resource, target, useProxy)
                    }.onSuccess {
                        updated.incrementAndGet()
                    }.onFailure { error ->
                        failures += "${resource.name}: ${error.message ?: error::class.java.simpleName}"
                    }
                }
            }
            futures.forEach { runCatching { it.get() } }
        } finally {
            executor.shutdownNow()
        }
        val updatedCount = updated.get()
        val failureSnapshot = failures.toList()
        if (updatedCount == 0 && failureSnapshot.isNotEmpty()) {
            throw IllegalStateException("外部资源更新失败: ${failureSnapshot.joinToString("；")}")
        }
        return PulseExternalResourceUpdateResult(
            updated = updatedCount,
            total = resources.size,
            failures = failureSnapshot,
        )
    }

    fun status(context: Context): List<PulseExternalResourceStatus> {
        return resources.map { resource ->
            val file = File(context.filesDir, resource.name)
            PulseExternalResourceStatus(
                name = resource.name,
                path = file.absolutePath,
                exists = file.exists() && file.isFile && file.length() > 0,
                sizeBytes = if (file.exists()) file.length() else 0,
                updatedAt = if (file.exists()) file.lastModified() else 0,
            )
        }
    }

    private fun extractBundledAsset(context: Context, assetName: String, target: File): Boolean {
        val candidates = listOf(
            "$BUNDLED_ASSET_DIR/$assetName",
            "$BUNDLED_ASSET_DIR/${assetName.lowercase()}",
            assetName,
            assetName.lowercase(),
        ).distinct()
        var inputStream = candidates.firstNotNullOfOrNull { path ->
            runCatching { context.assets.open(path) }.getOrNull()
        } ?: return false

        target.parentFile?.mkdirs()
        val temp = File(target.parentFile, "${target.name}.asset.part")
        try {
            if (temp.exists()) {
                temp.delete()
            }
            inputStream.use { input ->
                temp.outputStream().buffered(64 * 1024).use { output ->
                    input.copyTo(output, bufferSize = 64 * 1024)
                }
            }
            if (temp.length() <= 0L) {
                temp.delete()
                return false
            }
            if (target.exists() && !target.delete()) {
                throw IllegalStateException("无法替换 ${target.name}")
            }
            if (!temp.renameTo(target)) {
                throw IllegalStateException("无法保存 ${target.name}")
            }
            return true
        } finally {
            if (temp.exists()) {
                temp.delete()
            }
        }
    }

    private fun download(context: Context, resource: ExternalResource, target: File, useProxy: Boolean) {
        if (useProxy) {
            runCatching { download(resource, target, PulseLocalProxy.httpProxy(context)) }
                .onFailure { PulseLogStore.warn(context, "代理更新 ${resource.name} 失败，已尝试直连: ${it.message}") }
                .getOrNull()
                ?.let { return }
        }
        download(resource, target, Proxy.NO_PROXY)
    }

    private fun download(resource: ExternalResource, target: File, proxy: Proxy) {
        target.parentFile?.mkdirs()
        val temp = File(target.parentFile, "${target.name}.part")
        if (temp.exists() && !temp.delete()) {
            throw IllegalStateException("无法清理旧的临时文件 ${temp.name}")
        }
        val connection = URL(resource.url).openConnection(proxy) as HttpURLConnection
        try {
            connection.connectTimeout = 15_000
            connection.readTimeout = 60_000
            connection.requestMethod = "GET"
            connection.setRequestProperty("User-Agent", "Pulse Android")
            val code = connection.responseCode
            val stream = if (code in 200..299) connection.inputStream else connection.errorStream
            if (code !in 200..299) {
                val body = stream?.bufferedReader(Charsets.UTF_8)?.use { it.readText() }.orEmpty()
                throw IllegalStateException("${resource.name} 请求返回 $code: ${body.take(160)}")
            }
            temp.outputStream().buffered(64 * 1024).use { output ->
                val input = stream ?: throw IllegalStateException("${resource.name} 没有返回数据")
                input.use { it.copyTo(output, bufferSize = 64 * 1024) }
            }
            require(temp.length() > 0) { "${resource.name} 下载为空" }
            if (target.exists() && !target.delete()) {
                throw IllegalStateException("无法替换 ${target.name}")
            }
            if (!temp.renameTo(target)) {
                throw IllegalStateException("无法保存 ${target.name}")
            }
        } finally {
            connection.disconnect()
            if (temp.exists()) {
                temp.delete()
            }
        }
    }

    private data class ExternalResource(
        val name: String,
        val url: String,
    )
}
