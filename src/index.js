import * as asn1js from 'asn1js'
import { Certificate, CertificateRevocationList } from 'pkijs'



// Modern Cloudflare Workers export pattern
export default {
  async fetch(request, env, ctx) {
    return handleRequest(request, env, ctx)
  }
}
   
  // Function to extract CRL Distribution Points from certificate
  function extractCRLDistributionPoints(certDerBase64) {
    try {
      // Decode base64 to binary
      const binaryString = atob(certDerBase64)
      const bytes = new Uint8Array(binaryString.length)
      for (let i = 0; i < binaryString.length; i++) {
        bytes[i] = binaryString.charCodeAt(i)
      }
      
      // Parse the certificate
      const asn1 = asn1js.fromBER(bytes.buffer)
      const certificate = new Certificate({ schema: asn1.result })
      
      // Find the CRL Distribution Points extension (OID: 2.5.29.31)
      const crlDistPointsExt = certificate.extensions?.find(
        ext => ext.extnID === '2.5.29.31'
      )
      
      if (!crlDistPointsExt) {
        console.log('No CRL Distribution Points extension found')
        return null
      }
      
      console.log('CRL extension found, parsing...')
      
      // Parse the extension value
      const crlDistPoints = asn1js.fromBER(crlDistPointsExt.extnValue.valueBlock.valueHex)
      
      // Extract URLs from distribution points - recursive search for URI type (tag 6)
      const urls = []
      
      function extractURIs(obj) {
        if (!obj) return
        
        // Check if this is a URI (context-specific tag 6)
        if (obj.idBlock && obj.idBlock.tagNumber === 6) {
          try {
            const url = String.fromCharCode.apply(null, new Uint8Array(obj.valueBlock.valueHex))
            if (/^https?:\/\//i.test(url)) {
              console.log('Found CRL URL:', url)
              urls.push(url)
            }
            else{
              console.log('Found non-HTTP CRL URL:', url)
            }
          } catch (e) {
            console.error('Error decoding URI:', e)
          }
        }
        
        // Recursively search in nested structures
        if (obj.valueBlock && obj.valueBlock.value) {
          if (Array.isArray(obj.valueBlock.value)) {
            for (const item of obj.valueBlock.value) {
              extractURIs(item)
            }
          } else {
            extractURIs(obj.valueBlock.value)
          }
        }
      }
      
      extractURIs(crlDistPoints.result)
      
      return urls.length > 0 ? urls : null
    } catch (error) {
      console.error('Error extracting CRL Distribution Points:', error)
      console.error('Error stack:', error.stack)
      return null
    }
  }

// Handles optional CRL refresh header, extracts CRL Distribution Points, and evaluates revocation.
// Returns a Response on failure or null to continue.
async function performCRLChecks(ctx, env, request, headers, cert) {
  // Optional header that will force the worker to get an updated CRL list
  const FORCE_CRL_REFRESH_HEADER = 'force-crl-refresh'
  // Check to see if we were asked to force a CRL refresh
  const forceCRLRefresh = request.headers.get(FORCE_CRL_REFRESH_HEADER)
    ? true
    : false

  // Extract CRL Distribution Points
  let crlDistPoints = extractCRLDistributionPoints(cert)
  
  // console.log('X-Client-Cert-CRL-URLs:', crlDistPoints)

  // Add CRL Distribution Points header if found
  if (crlDistPoints && Array.isArray(crlDistPoints) && crlDistPoints.length > 0) {
    headers.set('X-Client-Cert-CRL-URLs', crlDistPoints.join(','))
    console.log('CRL URLs added to header:', crlDistPoints.join(','))
  } else {
    console.log('No CRL Distribution Points found in certificate')
  }
  
  // Iterate over all CRL distribution points and evaluate revocation
  let loadedAnyCRL = false
  for (const dp of crlDistPoints) {
    const CRL_KV_KEY = `CRL_${btoa(dp)}` 
    const CRL_URL = dp
    try {
      const crl = await loadCRL(ctx, env, CRL_URL, CRL_KV_KEY, false)
      if (crl) {
        // Check if CRL was actually processed
        if (!crl.processed) {
          console.log('⚠️ CRL not yet processed (pending housekeeping), failing open - allowing request to proceed')
          // CRL is queued but not yet processed - we can't validate against it
          // Fail open: mark as loaded and allow request to proceed without blocking
          continue
        }
        
        loadedAnyCRL = true
        // Check if the certificate the user presented is in this CRL (using Set for O(1) lookup)
        if (crl.revokedSerialNumbers && crl.revokedSerialNumbers.has(request.cf.tlsClientAuth.certSerial)) {
          console.log('Certificate has been revoked', request.cf.tlsClientAuth.certSerial)
          return new Response('Certificate has been revoked', { status: 562 })
        }
      }
    } catch (e) {
      console.error('Failed to load CRL from distribution point:', CRL_URL, e)
      // Continue to next distribution point
    }
  }

  // If none of the CRLs could be loaded, fail open (allow request to proceed)
  if (!loadedAnyCRL) {
    console.log('failed to load CRL from any distribution point - failing open')
    return null
  }

  return null
}

// Verifies the client's CN against the per-host allowlist in KV.
// Returns a Response on failure (403) or null on success.
async function verifyClientCNAgainstAllowlist(env, request, headers, host, clientCN) {
  // KV namespace storing CN whitelist for each host
  const WL_KEY = `CN_WL_${btoa(host)}`

  // console.log('Checking CN whitelist')
  // Get the client CN allowlist from workers kv (returns Set of lowercase CNs)
  const allowedCNsLowerSet = await loadCNWhitelist(env, host)

  // Fail closed if no allowlist configured for this host
  if (!allowedCNsLowerSet || !(allowedCNsLowerSet instanceof Set)) {
    console.log('client CN allowlist not configured', clientCN)
    return new Response('client CN allowlist not configured', { status: 560 })
  }

  // Fail closed if the client CN is not in the allowlist (case-insensitive check)
  if (!clientCN) {
    console.log('client certificate not allowed - no CN provided')
    return new Response('client certificate not allowed', { status: 561 })
  }

  // Case-insensitive lookup using Set.has() - O(1) operation
  const clientCNLower = clientCN.toLowerCase()
  if (!allowedCNsLowerSet.has(clientCNLower)) {
    console.log('client certificate not allowed', clientCN)
    return new Response('client certificate not allowed', { status: 561 })
  }

  return null
}

function extractCNFromDN(dn) {
  if (!dn || typeof dn !== 'string') return null
  const m = dn.match(/(?:^|,\s*)CN=([^,]+)(?:,|$)/i)
  return m ? m[1] : null
}

// Function that converts the base64 encoded DER certificate to PEM format
function toPem(base64) {
  let pem = '-----BEGIN CERTIFICATE-----\n'
  // Add a new line after every 64 characters
  for (let i = 0; i < base64.length; i += 64) {
    pem += base64.slice(i, i + 64) + '\n'
  }
  pem += '-----END CERTIFICATE-----\n'
  // I do not think escape(pem) actually does anything
  return pem
}

/**
 * Helper function that converts a buffer to a hex string
 * @param {*} inputBuffer
 */
function bufToHex(inputBuffer) {
  let result = ''
  for (const item of new Uint8Array(inputBuffer, 0, inputBuffer.byteLength)) {
    const str = item.toString(16).toUpperCase()
    if (str.length === 1) result += '0'
    result += str
  }
  return result.trim()
}

/**
 * Fetchs a CRL list, parses out the serial numbers, and stores them into workers kv
 */
async function updateCRL(env, CRL_URL, CRL_KV_KEY) {
  console.log('Updating CRL', CRL_URL)
  const crlResp = await fetch(CRL_URL)
  if (crlResp.status !== 200) {
    throw new Error(`failed to fetch crl with status ${crlResp.status}`)
  }

  const buf = await crlResp.arrayBuffer()
  const sizeInMB = (buf.byteLength / (1024 * 1024)).toFixed(2)
  console.log('Fetched CRL', { bytes: buf.byteLength, sizeMB: sizeInMB })

  const SIZE_THRESHOLD = 5 * 1024 * 1024 // 5MB threshold

  // Check if CRL is too large - defer to housekeeping container for processing
  if (buf.byteLength > SIZE_THRESHOLD) {
    console.log(`⚠️ Large CRL detected (${sizeInMB}MB) - Deferring to housekeeping container for processing`)
    
    // Store raw CRL data and metadata in LARGE_CRL_QUEUE namespace for deferred processing
    const queueEntry = {
      url: CRL_URL,
      kvKey: CRL_KV_KEY,
      sizeBytes: buf.byteLength,
      sizeMB: sizeInMB,
      queuedAt: new Date().toISOString(),
      processedByHousekeeping: false,
      processedAt: null,
      
    }
    
    // Store in LARGE_CRL_QUEUE namespace
    const queueKey = `QUEUE_${CRL_KV_KEY}`
    await env.LARGE_CRL_QUEUE.put(queueKey, JSON.stringify(queueEntry))
    console.log(`✓ Large CRL queued for processing: ${queueKey}`)
    
    // Return a placeholder CRL object indicating it's pending processing
    return {
      processed: false,
      pending: true,
      next_update: null,
      this_update: new Date().toISOString(),
      revokedSerialNumbers: new Set(), // Empty set - not yet processed
      sizeBytes: buf.byteLength,
      queueKey: queueKey
    }
  }

  let nextUpdate, thisUpdate, revokedSerialNumbers

  // Try PKI.js CertificateRevocationList.fromBER() first (for CRLs < 5MB)
  if (buf.byteLength < SIZE_THRESHOLD) {
    try {
    // const crlObject = CertificateRevocationList.fromBER(buf)

        // const buf = await crlResp.arrayBuffer()
    const asn1 = asn1js.fromBER(buf)
    const crlObject = new CertificateRevocationList({
      schema: asn1.result,
    })
    console.log('CRL parsed with PKI.js fromBER()')
    
    nextUpdate = crlObject.nextUpdate?.value || null
    thisUpdate = crlObject.thisUpdate?.value || null
    
    const revoked = Array.isArray(crlObject.revokedCertificates) ? crlObject.revokedCertificates : []
    // Optimized: Use Set for O(1) lookups and better memory efficiency
    revokedSerialNumbers = new Set()
    for (let i = 0; i < revoked.length; i++) {
      try {
        const serial = bufToHex(revoked[i].userCertificate.valueBlock.valueHex)
        revokedSerialNumbers.add(serial)
      } catch (_) {
        // Skip invalid entries
      }
    }
    
    console.log('CRL loaded via PKI.js', { 
      revokedCount: revokedSerialNumbers.size
    })
    
  } catch (e) {
    console.error('PKI.js CRL parsing failed:', e.message)
    throw new Error(`Failed to parse CRL: ${e.message}`)
  }
  }

  // Calculate SHA-256 hash of the downloaded CRL
  const hashBuffer = await crypto.subtle.digest('SHA-256', buf)
  const crlHash = bufToHex(hashBuffer)

  const newCRL = {
    next_update: nextUpdate,
    this_update: thisUpdate,
    crl_hash: crlHash,
    // Convert Set to Array for JSON serialization
    revokedSerialNumbers: Array.from(revokedSerialNumbers),
  }
  
  await env.CRL_NAMESPACE.put(CRL_KV_KEY, JSON.stringify(newCRL))
  
  // Return with Set for immediate use
  return {
    processed: true,
    next_update: nextUpdate,
    this_update: thisUpdate,
    revokedSerialNumbers: revokedSerialNumbers,
  }
}

async function loadCRL(ctx, env, crlUrl, crlKvKey, forceCRLRefresh = false) {
  console.log('Loading CRL', { url: crlUrl, kvKey: crlKvKey })
  // Force a refresh of the CRL list if needed
  if (forceCRLRefresh) {
    return await updateCRL(env, crlUrl, crlKvKey)
  }

  // attempt to get the CRL from workers kv first
  let crl = await env.CRL_NAMESPACE.get(crlKvKey, 'json')
  if (!crl) {
    // Check if we should defer new CRLs to housekeeping queue
    const deferNewCRLs = env.DEFER_NEW_CRLS === 'true' || env.DEFER_NEW_CRLS === true
    
    if (deferNewCRLs) {
      console.log('⚠️ CRL not in KV and DEFER_NEW_CRLS enabled - queueing for housekeeping container')
      
      // Queue the CRL for processing by housekeeping container
      const queueEntry = {
        url: crlUrl,
        kvKey: crlKvKey,
        sizeBytes: null, // Unknown until downloaded
        sizeMB: null,
        queuedAt: new Date().toISOString(),
        processedByHousekeeping: false,
        processedAt: null,
        reason: 'new_crl_deferred'
      }
      
      const queueKey = `QUEUE_${crlKvKey}`
      await env.LARGE_CRL_QUEUE.put(queueKey, JSON.stringify(queueEntry))
      console.log(`✓ New CRL queued for processing: ${queueKey}`)
      
      // Return unprocessed state
      return {
        processed: false,
        pending: true,
        deferred_reason: 'new_crl',
        next_update: null,
        this_update: new Date().toISOString(),
        revokedSerialNumbers: new Set(),
        queueKey: queueKey
      }
    }
    
    // the CRL wasn't in workers kv, so go fetch it from the source
    crl = await updateCRL(env, crlUrl, crlKvKey)
    
    // If CRL was not processed (deferred to queue), return it as-is
    // The calling function will handle the unprocessed state
    if (crl && !crl.processed) {
      console.log('⚠️ CRL deferred to queue, returning unprocessed state to caller')
      return crl
    }
  } else {
    // Convert Array back to Set for O(1) lookup performance
    crl.revokedSerialNumbers = new Set(crl.revokedSerialNumbers)
    crl.processed = true // Mark as processed since it's from KV
  }

  // ################## CRL refresh has been pushed to housekeeping container ##################
  //// Check to see if we should refresh the CRL
  // const nextUpdate = Date.parse(crl.nextUpdate)
  // const now = new Date()
  // if (now > nextUpdate) {
  //   // it is time to update the CRL. Out of band send a request to update the workers kv key
  //   ctx.waitUntil(updateCRL(env, crlUrl, crlKvKey))
  // }

  return crl
}

// Helper to build the CN whitelist KV key for a given host header (may include port)
function cnWhitelistKeyForHost(hostHeader) {
  return `CN_WL_${btoa(hostHeader)}`
}

// Loads the CN whitelist for the given host from KV. Returns a Set of lowercase CNs or null.
async function loadCNWhitelist(env, hostHeader) {
  const kvKey = cnWhitelistKeyForHost(hostHeader)
  const entry = await env.CN_WHITELIST.get(kvKey, 'json')
  if (!entry || !entry.common_names || typeof entry.common_names !== 'object') {
    return null
  }
  
  // Convert to Set of lowercase CNs for O(1) lookup
  const allowedCNsLowerSet = new Set(
    Object.keys(entry.common_names)
      .filter(key => entry.common_names[key] === true)
      .map(key => key.toLowerCase())
  )
  
  return allowedCNsLowerSet
}

// Checks the request host against env.MTLS_HOST and optionally passes through.
// Returns an object { host, response } where response is a Response or null.
async function hostGateOrPassThrough(request, env, headers) {
  // Check if the host header matches the target
  let host = headers.get('host')

  console.log('host', host)
  console.log('MTLS_HOST', env.MTLS_HOST)
  if (host !== env.MTLS_HOST) {
    // Pass through without modification for other hosts
    return { host, response: await fetch(request) }
  }
  return { host, response: null }
}

// Function that handle the request
async function handleRequest(request, env, ctx) {
  if (
    request.cf &&
    request.cf.tlsClientAuth &&
    request.cf.tlsClientAuth.certPresented &&
    request.cf.tlsClientAuth.certVerified === 'SUCCESS'
  ) {
    // Create a headers object from the request headers
    let headers = new Headers(request.headers)

    const { host, response } = await hostGateOrPassThrough(request, env, headers)
    if (response) return response

    // Extract the client certificate common name and set it as a header
    const subjectDN = request.cf.tlsClientAuth.certSubjectDN
    const clientCN = extractCNFromDN(subjectDN)

    // Set the client CN as a header
    if (clientCN) {
      headers.set('X-Client-CN', clientCN)
    }

    if (env.ENABLE_CN_WHITELIST === 'true') {
      const cnCheckResponse = await verifyClientCNAgainstAllowlist(env, request, headers, host, clientCN)
      if (cnCheckResponse) return cnCheckResponse
    }



    // Get the base64 encoded DER certificate and subject
    let cert = headers.get('cf-client-cert-der-base64')
    
    


    if (env.ENABLE_CRL_CHECK === 'true') {
      try {
        const crlResponse = await performCRLChecks(ctx, env, request, headers, cert)
        if (crlResponse) return crlResponse
      } catch (e) {
        console.error('CRL check failed:', e)
        
        // // Fail Open if CRL check fails
        // let requestClone = new Request(request, { headers: headers })
        // // Fetch the request
        // return await fetch(requestClone)
        return await fetch(request)
      }
    }

    // // Clone the request with the updated headers
    // let requestClone = new Request(request, { headers: headers })
    // // Fetch the request
    // return await fetch(requestClone)
    return await fetch(request)
  }

    else {
  // return new Response('Certificate Verifications failed ', { status: 564 })
      return await fetch(request)
    }

}