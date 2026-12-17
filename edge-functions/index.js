import JSEncrypt from 'jsencrypt'

/**
 * 绿联 UGOS Docker 端口反代（EdgeOne Pages 版）
 *
 * 链路：
 *   alias -> 节点域名 -> verify/check(RSA 公钥) -> verify/login(api_token + 会话 cookie)
 *   -> gateway/proxy/dockerToken(一次性 token) -> /api/ugreen/auth?token=... (认证页)
 *   -> 从认证页 HTML 脚本里取出 ugreen-proxy-token（现在不再走 Set-Cookie 响应头）
 *   -> 带着它反代目标容器
 *
 * KV 结构（前缀 v2，避免读到旧版本写坏的缓存）：
 *   v2:proxy:{alias}:{port}      { origin, token, savedAt }   代理 token 缓存
 *   v2:session:{alias}:{user}    { link, dockerDomain, apiToken, cookie, publicKey, savedAt }  登录态缓存
 */

const KV_PREFIX = 'v2'
const LOGIN_CACHE_TTL = 10 * 60 * 1000
const TOKEN_CACHE_TTL = 12 * 60 * 60 * 1000
const REQUEST_TIMEOUT = 15000

/* ------------------------------ 基础工具 ------------------------------ */

const fetchTimeout = (url, init = {}) => {
    const opts = {...init}
    if (typeof AbortSignal !== 'undefined' && typeof AbortSignal.timeout === 'function') {
        opts.signal = AbortSignal.timeout(REQUEST_TIMEOUT)
    }
    return fetch(url, opts)
}

const safeJson = async res => {
    try {
        return await res.json()
    } catch {
        return null
    }
}

const parseCookies = header => {
    const out = {}
    if (!header) return out
    for (const part of String(header).split(';')) {
        const i = part.indexOf('=')
        if (i <= 0) continue
        const key = part.slice(0, i).trim()
        let value = part.slice(i + 1).trim()
        try {
            value = decodeURIComponent(value)
        } catch {
        }
        if (key) out[key] = value
    }
    return out
}

const cookieHeader = obj =>
    Object.entries(obj)
        .filter(([, value]) => value != null && value !== '')
        .map(([key, value]) => `${key}=${encodeURIComponent(value)}`)
        .join('; ')

const setCookiesOf = res => {
    if (typeof res.headers.getSetCookie === 'function') return res.headers.getSetCookie()
    const raw = res.headers.get('set-cookie')
    return raw ? [raw] : []
}

const pickSetCookie = (list, name) => {
    for (const line of list) {
        // 兜底 get('set-cookie') 可能把多条 cookie 用逗号拼在一起
        for (const part of String(line).split(/,(?=\s*[A-Za-z0-9_-]+=)/)) {
            const first = part.split(';')[0]
            const i = first.indexOf('=')
            if (i > 0 && first.slice(0, i).trim() === name) return first.slice(i + 1).trim()
        }
    }
    return null
}

/* ------------------------------ KV 封装 ------------------------------ */

const resolveKv = env => {
    if (env && env.nas) return env.nas
    if (typeof nas !== 'undefined') return nas
    return null
}

const kvGet = async (kv, key) => {
    try {
        const raw = await kv.get(key)
        if (raw == null) return null
        return typeof raw === 'string' ? JSON.parse(raw) : raw
    } catch (error) {
        console.log('[kv] get 失败', key, error?.message || error)
        return null
    }
}

const kvPut = async (kv, key, value, ttlSec) => {
    const raw = JSON.stringify(value)
    if (ttlSec > 0) {
        try {
            await kv.put(key, raw, {expirationTtl: ttlSec})
            return
        } catch (error) {
            // 有些 KV 绑定不认 expirationTtl，退回两参写法
        }
    }
    try {
        await kv.put(key, raw)
    } catch (error) {
        console.log('[kv] put 失败', key, error?.message || error)
    }
}

const kvDelete = async (kv, key) => {
    try {
        await kv.delete(key)
    } catch (error) {
        console.log('[kv] delete 失败', key, error?.message || error)
    }
}

/* ------------------------------ UGOS 协议 ------------------------------ */

const rsaEncrypt = (pem, text) => {
    // 绿联下发的 PEM 头写着 BEGIN RSA PUBLIC KEY，内容其实是 SPKI，JSEncrypt 两种都能吃，这里都试一遍
    for (const key of [pem, pem.replace(/RSA PUBLIC KEY/g, 'PUBLIC KEY')]) {
        try {
            const encryptor = new JSEncrypt()
            encryptor.setPublicKey(key)
            const out = encryptor.encrypt(text)
            if (out) return out
        } catch {
        }
    }
    throw new Error('RSA 加密密码失败')
}

const resolveNode = async alias => {
    const res = await fetchTimeout('https://api-zh.ugnas.com/api/p2p/v2/ta/nodeInfo/byAlias', {
        method: 'POST',
        headers: {'content-type': 'application/json'},
        body: JSON.stringify({alias})
    })
    const json = await safeJson(res)
    if (!json || json.code !== 200 || !json.data?.relayDomain) {
        throw new Error(`节点解析失败: code=${json?.code ?? res.status} msg=${json?.msg || ''}`)
    }
    return {
        link: `https://${alias}.${json.data.relayDomain}`,
        dockerDomain: json.data.dockerDomain || ''
    }
}

const login = async (link, config) => {
    // 1. 预检拿 RSA 公钥
    const check = await fetchTimeout(`${link}/ugreen/v1/verify/check`, {
        method: 'POST',
        headers: {'content-type': 'application/json'},
        body: JSON.stringify({username: config.username})
    })
    const rsaB64 = check.headers.get('x-rsa-token')
    if (!rsaB64) throw new Error(`预检未返回公钥: HTTP ${check.status}`)

    // 2. 加密密码并登录
    const password = rsaEncrypt(atob(rsaB64), config.password)
    const res = await fetchTimeout(`${link}/ugreen/v1/verify/login`, {
        method: 'POST',
        headers: {'content-type': 'application/json'},
        body: JSON.stringify({
            is_simple: true,
            keepalive: false,
            otp: true,
            username: config.username,
            password
        })
    })
    const json = await safeJson(res)
    if (!json || json.code !== 200 || !json.data?.token) {
        throw new Error(`登录失败: code=${json?.code ?? res.status} msg=${json?.msg || ''}`)
    }

    const cookies = setCookiesOf(res)
    const tokenCookie = pickSetCookie(cookies, 'token')
    const uidCookie = pickSetCookie(cookies, 'token_uid')
    return {
        apiToken: json.data.token,
        cookie: tokenCookie
            ? `token=${tokenCookie}; token_uid=${uidCookie || '1000'}`
            : `token=${json.data.token}; token_uid=1000`,
        publicKey: json.data.public_key ? atob(json.data.public_key) : '',
        savedAt: Date.now()
    }
}

const fetchAuthUrl = async (session, config) => {
    const url = `${session.link}/ugreen/v1/gateway/proxy/dockerToken`
        + `?port=${encodeURIComponent(config.port)}&token=${encodeURIComponent(session.apiToken)}`
    const res = await fetchTimeout(url, {
        headers: {Cookie: session.cookie, 'Client-Id': 'ugreen-sdk'}
    })
    const json = await safeJson(res)
    if (json?.code === 200 && json.data?.redirect_url) return json.data.redirect_url
    if (json?.code === 200 && json.data?.token) {
        const host = `app-${config.port}-${config.alias}.${session.dockerDomain}`
        return `https://${host}/api/ugreen/auth?token=${encodeURIComponent(json.data.token)}`
    }
    throw new Error(`换取一次性令牌失败: code=${json?.code ?? res.status} msg=${json?.msg || ''}`)
}

const exchangeProxyToken = async authUrl => {
    const origin = new URL(authUrl).origin
    let url = authUrl
    for (let hop = 0; hop < 3; hop++) {
        const res = await fetchTimeout(url, {redirect: 'manual'})
        // 老版本网关直接 Set-Cookie 下发
        const fromCookie = pickSetCookie(setCookiesOf(res), 'ugreen-proxy-token')
        if (fromCookie) return {origin, token: fromCookie}
        // 现版本：认证页是 HTML，脚本里 document.cookie = 'ugreen-proxy-token=xxx; ...'
        const html = await res.text().catch(() => '')
        const matched = html.match(/ugreen-proxy-token=([^;'"\s<&]+)/)
        if (matched) return {origin, token: decodeURIComponent(matched[1])}
        const location = res.headers.get('location')
        if (location && res.status >= 300 && res.status < 400) {
            url = new URL(location, url).href
            continue
        }
        throw new Error(`认证页未返回代理 token: HTTP ${res.status} ${html.replace(/\s+/g, ' ').slice(0, 100)}`)
    }
    throw new Error('认证页重定向次数过多')
}

/* ------------------------------ 反代 ------------------------------ */

/**
 * 判断上游响应是不是网关在说“你这个代理 token 不算数”
 * 现在网关的拒绝姿势：302 Location: http://{alias}.{relay}.ug.link/desktop/#/login/account
 * 老姿势：200 的 errorPage HTML（https://www.ug.link/errorPage），现在靠 302 已足够识别。
 * 注意：EdgeOne 的 Response.clone() 不保证 tee body，别在这里读响应体，会把要返回的 body 吃掉。
 */
const isGatewayRejection = async res => {
    if (res.status === 401) return true
    if (res.status >= 300 && res.status < 400) {
        const location = res.headers.get('location')
        if (!location) return false
        try {
            const u = new URL(location, 'https://placeholder.invalid')
            const isUgHost = /(^|\.)ug\.link$/i.test(u.hostname)
            return isUgHost && /\/desktop|login/i.test(u.pathname + u.hash)
        } catch {
            return false
        }
    }
    return false
}

const proxyRequest = async ({request, origin, token, body}) => {
    const reqUrl = new URL(request.url)
    const target = new URL(reqUrl.pathname + reqUrl.search, origin)
    const headers = new Headers(request.headers)
    headers.set('host', target.host)
    // 让容器直接回明文，避免运行时自动解压后仍把 content-encoding / content-length 原样透传给浏览器
    headers.set('accept-encoding', 'identity')

    const cookies = parseCookies(headers.get('cookie'))
    cookies['ugreen-proxy-token'] = token
    headers.set('cookie', cookieHeader(cookies))

    return fetchTimeout(target, {
        method: request.method,
        headers,
        body: body === undefined ? undefined : body,
        redirect: 'manual'
    })
}

const relayResponse = (upstream, upstreamOrigin, label) => {
    const headers = new Headers(upstream.headers)
    const location = headers.get('location')
    if (location) {
        try {
            const u = new URL(location)
            // 目标容器自己发的绝对跳转（指向网关域名）改写成相对路径，别把用户甩去 app-xxx.ugdocker.link
            if (u.origin === upstreamOrigin) headers.set('location', u.pathname + u.search + u.hash)
        } catch {
            // 相对路径，不动
        }
    }
    // fetch 在边缘运行时会自动解压，上游的 content-encoding / content-length 已经对不上了，
    // 浏览器按 br/gzip 去解明文 HTML 就是白屏；直接干掉，由运行时重新计算传输长度
    headers.delete('content-encoding')
    headers.delete('content-length')
    headers.set('x-edge-kv', label)
    headers.set('x-edge-upstream', upstreamOrigin)
    const nullBody = upstream.status === 204 || upstream.status === 205 || upstream.status === 304
    return new Response(nullBody ? null : upstream.body, {
        status: upstream.status,
        statusText: upstream.statusText,
        headers
    })
}

/* ------------------------------ 入口 ------------------------------ */

export async function onRequest(context) {
    const request = context.request
    const env = context.env || {}
    const config = {
        alias: env.UG_ALIAS,
        username: env.UG_USERNAME,
        password: env.UG_PASSWORD,
        port: env.UG_PORT
    }
    if (!config.alias || !config.username || !config.password || !config.port) {
        return new Response('环境变量不完整：需要 UG_ALIAS / UG_USERNAME / UG_PASSWORD / UG_PORT', {status: 500})
    }
    const kv = resolveKv(env)
    if (!kv) {
        return new Response('找不到 KV 绑定：请把 KV 命名空间绑定为 nas', {status: 500})
    }

    const proxyKey = `${KV_PREFIX}:proxy:${config.alias}:${config.port}`
    const sessionKey = `${KV_PREFIX}:session:${config.alias}:${config.username}`
    const hasBody = request.method !== 'GET' && request.method !== 'HEAD'
    const body = hasBody ? await request.arrayBuffer() : undefined

    // 1. 先试缓存里的代理 token
    const cached = await kvGet(kv, proxyKey)
    if (cached?.origin && cached?.token && Date.now() - (cached.savedAt || 0) < TOKEN_CACHE_TTL) {
        try {
            const upstream = await proxyRequest({request, origin: cached.origin, token: cached.token, body})
            if (!(await isGatewayRejection(upstream))) {
                return relayResponse(upstream, cached.origin, 'hit')
            }
            console.log('[ug] 缓存 token 被网关拒绝，删除并重新登录')
        } catch (error) {
            console.log('[ug] 缓存 token 请求异常:', error?.message || error)
        }
        await kvDelete(kv, proxyKey)
    }

    // 2. 重新拿 token（优先复用登录态，不行再完整登录）
    try {
        let session = await kvGet(kv, sessionKey)
        let authUrl = null
        if (session?.apiToken && session?.link && Date.now() - (session.savedAt || 0) < LOGIN_CACHE_TTL) {
            try {
                authUrl = await fetchAuthUrl(session, config)
            } catch (error) {
                console.log('[ug] 复用登录态失败:', error?.message || error)
                session = null
            }
        }
        if (!authUrl) {
            const node = await resolveNode(config.alias)
            session = await login(node.link, config)
            session.link = node.link
            session.dockerDomain = node.dockerDomain
            await kvPut(kv, sessionKey, session, Math.floor(LOGIN_CACHE_TTL / 1000))
            authUrl = await fetchAuthUrl(session, config)
        }

        const {origin, token} = await exchangeProxyToken(authUrl)
        const upstream = await proxyRequest({request, origin, token, body})
        if (await isGatewayRejection(upstream)) {
            throw new Error(`新 token 仍被网关拒绝（HTTP ${upstream.status}）`)
        }
        await kvPut(kv, proxyKey, {origin, token, savedAt: Date.now()}, Math.floor(TOKEN_CACHE_TTL / 1000))
        return relayResponse(upstream, origin, 'miss')
    } catch (error) {
        console.log('[ug] 刷新失败:', error?.message || error)
        return new Response('访问出错：' + (error?.message || '未知错误'), {status: 502})
    }
}
