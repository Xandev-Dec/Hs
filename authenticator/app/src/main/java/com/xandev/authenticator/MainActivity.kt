package com.xandev.authenticator

import android.os.Bundle
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.net.Uri
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.QrCodeScanner
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import com.google.zxing.integration.android.IntentIntegrator
import org.json.JSONArray
import org.json.JSONObject
import java.nio.ByteBuffer
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import kotlinx.coroutines.delay

data class TotpAccount(val issuer: String, val label: String, val secret: String, val digits: Int = 6, val period: Int = 30, val algorithm: String = "SHA1")

class MainActivity : ComponentActivity() {
    private val accounts = mutableStateListOf<TotpAccount>()
    private val prefs by lazy {
        val key = MasterKey.Builder(this).setKeyScheme(MasterKey.KeyScheme.AES256_GCM).build()
        EncryptedSharedPreferences.create(this, "vault", key,
            EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
            EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM)
    }
    private val scanLauncher = registerForActivityResult( androidx.activity.result.contract.ActivityResultContracts.StartActivityForResult() ) { result ->
        val data = IntentIntegrator.parseActivityResult(result.resultCode, result.data)
        val raw = data?.contents
        if (!raw.isNullOrBlank()) {
            try { addAccount(parseOtpUri(raw)); saveAccounts(); Toast.makeText(this, "Akun berhasil ditambahkan", Toast.LENGTH_SHORT).show() }
            catch (e: Exception) { Toast.makeText(this, "QR tidak valid: ${e.message}", Toast.LENGTH_LONG).show() }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        loadAccounts()
        setContent { AuthenticatorScreen() }
    }

    private fun addAccount(a: TotpAccount) {
        require(a.secret.isNotBlank() && decodeBase32(a.secret).isNotEmpty()) { "Secret key tidak valid" }
        require(a.digits in 6..8 && a.period in 15..120) { "Pengaturan OTP tidak didukung" }
        accounts.add(a)
    }
    private fun saveAccounts() {
        val arr = JSONArray()
        accounts.forEach { a -> arr.put(JSONObject().put("issuer",a.issuer).put("label",a.label).put("secret",a.secret).put("digits",a.digits).put("period",a.period).put("algorithm",a.algorithm)) }
        prefs.edit().putString("accounts", arr.toString()).apply()
    }
    private fun loadAccounts() {
        try {
            val arr = JSONArray(prefs.getString("accounts","[]"))
            for (i in 0 until arr.length()) {
                val o = arr.getJSONObject(i)
                accounts.add(TotpAccount(o.optString("issuer"),o.optString("label"),o.getString("secret"),o.optInt("digits",6),o.optInt("period",30),o.optString("algorithm","SHA1")))
            }
        } catch (_: Exception) { accounts.clear() }
    }

    @OptIn(ExperimentalMaterial3Api::class)
    @Composable private fun AuthenticatorScreen() {
        var tick by remember { mutableLongStateOf(System.currentTimeMillis()/1000) }
        var showAdd by remember { mutableStateOf(false) }
        var issuer by remember { mutableStateOf("") }
        var label by remember { mutableStateOf("") }
        var secret by remember { mutableStateOf("") }
        var error by remember { mutableStateOf("") }
        LaunchedEffect(Unit) { while (true) { tick = System.currentTimeMillis()/1000; delay(500) } }
        MaterialTheme(colorScheme = darkColorScheme()) {
            Scaffold(topBar = { TopAppBar(title = { Text("Xan Authenticator", fontWeight = FontWeight.Bold) }) },
                floatingActionButton = { FloatingActionButton(onClick = { showAdd = true }) { Icon(Icons.Default.Add, "Tambah akun") } }) { pad ->
                Column(Modifier.fillMaxSize().padding(pad).padding(16.dp)) {
                    Text("Kode verifikasi dua langkah", color = MaterialTheme.colorScheme.onSurfaceVariant)
                    Spacer(Modifier.height(12.dp))
                    if (accounts.isEmpty()) {
                        Card(Modifier.fillMaxWidth()) { Column(Modifier.padding(20.dp), horizontalAlignment = Alignment.CenterHorizontally) {
                            Text("Belum ada akun", fontSize = 20.sp, fontWeight = FontWeight.Bold)
                            Text("Tambahkan akun dengan memindai QR atau memasukkan secret key.")
                            Spacer(Modifier.height(12.dp))
                            Button(onClick = { showAdd = true }) { Text("Tambah akun") }
                        } }
                    } else {
                        LazyColumn(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                            items(accounts.toList()) { a ->
                                val remaining = a.period - (tick % a.period).toInt()
                                val code = try { makeTotp(a.secret, tick, a.period, a.digits, a.algorithm) } catch (_: Exception) { "------" }
                                Card(Modifier.fillMaxWidth(), shape = RoundedCornerShape(18.dp)) {
                                    Column(Modifier.padding(16.dp)) {
                                        Row(verticalAlignment = Alignment.CenterVertically) {
                                            Column(Modifier.weight(1f)) {
                                                Text(a.issuer.ifBlank { "Akun" }, fontWeight = FontWeight.Bold)
                                                Text(a.label, color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 13.sp)
                                            }
                                            IconButton(onClick = { accounts.remove(a); saveAccounts() }) { Icon(Icons.Default.Delete, "Hapus akun") }
                                        }
                                        Spacer(Modifier.height(10.dp))
                                        Row(verticalAlignment = Alignment.CenterVertically) {
                                            Text(code.chunked(3).joinToString(" "), fontSize = 30.sp, fontWeight = FontWeight.Bold, letterSpacing = 2.sp, modifier = Modifier.weight(1f))
                                            IconButton(onClick = {
                                                val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                                                cm.setPrimaryClip(ClipData.newPlainText("OTP", code))
                                                Toast.makeText(this@MainActivity, "Kode disalin", Toast.LENGTH_SHORT).show()
                                            }) { Icon(Icons.Default.ContentCopy, "Salin kode") }
                                        }
                                        LinearProgressIndicator(progress = { remaining.toFloat()/a.period }, modifier = Modifier.fillMaxWidth())
                                        Text("Kode berlaku ${remaining} detik", fontSize = 12.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if (showAdd) AlertDialog(onDismissRequest = { showAdd = false }, title = { Text("Tambah akun") },
                text = { Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(value = issuer, onValueChange = { issuer = it }, label = { Text("Layanan / issuer") }, singleLine = true)
                    OutlinedTextField(value = label, onValueChange = { label = it }, label = { Text("Nama akun") }, singleLine = true)
                    OutlinedTextField(value = secret, onValueChange = { secret = it.uppercase().replace(" ","") }, label = { Text("Secret key Base32") }, singleLine = true, keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Ascii))
                    if (error.isNotBlank()) Text(error, color = MaterialTheme.colorScheme.error)
                    OutlinedButton(onClick = {
                        try {
                            val intent = IntentIntegrator(this@MainActivity).setDesiredBarcodeFormats(IntentIntegrator.QR_CODE).setPrompt("Pindai QR otpauth://").createScanIntent()
                            scanLauncher.launch(intent); showAdd = false; error = ""
                        } catch (e: Exception) { error = "Tidak dapat membuka pemindai QR" }
                    }, modifier = Modifier.fillMaxWidth()) { Icon(Icons.Default.QrCodeScanner, null); Spacer(Modifier.width(8.dp)); Text("Pindai QR Code") }
                } },
                confirmButton = { TextButton(onClick = {
                    try {
                        addAccount(TotpAccount(issuer.trim(),label.trim(),secret.trim()))
                        saveAccounts(); issuer=""; label=""; secret=""; error=""; showAdd=false
                    } catch (e: Exception) { error = e.message ?: "Data tidak valid" }
                }) { Text("Simpan") } },
                dismissButton = { TextButton(onClick = { showAdd=false; error="" }) { Text("Batal") } })
        }
    }

    private fun parseOtpUri(raw: String): TotpAccount {
        val uri = Uri.parse(raw)
        require(uri.scheme == "otpauth" && uri.host == "totp") { "Gunakan QR TOTP (bukan HOTP)" }
        val secret = uri.getQueryParameter("secret") ?: error("Secret tidak ditemukan")
        val path = Uri.decode(uri.path.orEmpty().removePrefix("/"))
        val issuer = uri.getQueryParameter("issuer") ?: path.substringBefore(":", "")
        val label = if (path.contains(":")) path.substringAfter(":") else path
        return TotpAccount(issuer,label,secret.uppercase().replace(" ",""),uri.getQueryParameter("digits")?.toIntOrNull() ?: 6,uri.getQueryParameter("period")?.toIntOrNull() ?: 30,uri.getQueryParameter("algorithm") ?: "SHA1")
    }
}

private fun decodeBase32(input: String): ByteArray {
    val alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
    val clean = input.uppercase().replace("=","").replace(" ","")
    var buffer = 0; var bits = 0
    val out = ArrayList<Byte>()
    for (c in clean) {
        val v = alphabet.indexOf(c)
        require(v >= 0) { "Secret harus Base32" }
        buffer = (buffer shl 5) or v; bits += 5
        if (bits >= 8) { bits -= 8; out.add(((buffer shr bits) and 255).toByte()) }
    }
    return out.toByteArray()
}
private fun makeTotp(secret: String, epoch: Long, period: Int, digits: Int, algorithm: String): String {
    val counter = epoch / period
    val data = ByteBuffer.allocate(8).putLong(counter).array()
    val macName = when (algorithm.uppercase()) { "SHA256" -> "HmacSHA256"; "SHA512" -> "HmacSHA512"; else -> "HmacSHA1" }
    val mac = Mac.getInstance(macName)
    mac.init(SecretKeySpec(decodeBase32(secret), macName))
    val hash = mac.doFinal(data)
    val offset = hash[hash.size-1].toInt() and 0x0f
    val binary = ((hash[offset].toInt() and 0x7f) shl 24) or ((hash[offset+1].toInt() and 0xff) shl 16) or ((hash[offset+2].toInt() and 0xff) shl 8) or (hash[offset+3].toInt() and 0xff)
    val mod = when (digits) { 8 -> 100000000; else -> 1000000 }
    return (binary % mod).toString().padStart(digits,'0')
}
