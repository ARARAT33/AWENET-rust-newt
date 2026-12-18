/* ONECOIN economy screen — wallet, exchange, contribution rewards and tiers.
   All visible strings come from the bilingual catalog (window.AWEI18N). */
(()=>{
let lastReceiptsData=null;
let lastCosignData=null;
const view=document.getElementById("view");
const T=(k,a)=>window.AWEI18N.t(k,a);
const base=()=>window.AWEUI&&typeof window.AWEUI.apiBase==="function"?window.AWEUI.apiBase():(location.protocol==="http:"||location.protocol==="https:"?location.origin:"http://127.0.0.1:41800");
const get=async p=>window.AWEUI&&window.AWEUI.request?window.AWEUI.request(p):fetch(base()+p,{cache:"no-store"}).then(async r=>{const t=await r.text();if(!r.ok)throw Error(t||("HTTP "+r.status));return JSON.parse(t)});
const post=async(p,b)=>window.AWEUI&&window.AWEUI.request?window.AWEUI.request(p,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(b)}):fetch(base()+p,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(b)}).then(async r=>{const t=await r.text();if(!r.ok)throw Error(t||("HTTP "+r.status));return JSON.parse(t)});
const esc=x=>String(x??"").replace(/[&<>'"]/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;","'":"&#39;","\"":"&quot;"}[c]));
const fmt=n=>(Number(n)||0).toLocaleString(undefined,{maximumFractionDigits:6})+" ONECOIN";
let offers=JSON.parse(localStorage.getItem("awenet.onecoin.offers")||"[]");
const tiers=[["FREE","tier_free_brief","tier_free_res","tier_free_reward"],["BASIC","tier_basic_brief","tier_basic_res","tier_basic_reward"],["NET+","tier_netplus_brief","tier_netplus_res","tier_netplus_reward"],["NET PRO","tier_netpro_brief","tier_netpro_res","tier_netpro_reward"],["NET ULTRA","tier_netultra_brief","tier_netultra_res","tier_netultra_reward"],["PRO","tier_pro_brief","tier_pro_res","tier_pro_reward"],["DATA GROUP","tier_datagroup_brief","tier_datagroup_res","tier_datagroup_reward"],["CENTRE GROUP","tier_centregroup_brief","tier_centregroup_res","tier_centregroup_reward"],["AWENET USER","tier_awenetuser_brief","tier_awenetuser_res","tier_awenetuser_reward"]];
function render(){
view.innerHTML="<div class=\"onecoin-hero\"><div><div class=\"eyebrow\">ONEBANK / ONECOIN</div><h1>"+T("oc_hero_title")+"</h1><p>"+T("oc_hero_sub")+"</p></div><div class=\"coin-orb\">1C</div></div>"+
"<div class=\"onecoin-grid\"><div class=\"card onecoin-stat\"><div class=\"metric-label\">"+T("oc_wallet")+"</div><div id=\"ocBalance\" class=\"metric\">"+T("oc_connecting")+"</div><div id=\"ocOwner\" class=\"muted\">"+T("oc_loading_aweid")+"</div></div><div class=\"card onecoin-stat\"><div class=\"metric-label\">"+T("oc_tier")+"</div><div id=\"ocTier\" class=\"metric\">"+T("oc_loading")+"</div><div id=\"ocContribution\" class=\"muted\">"+T("oc_contribution_verified")+"</div></div><div class=\"card onecoin-stat\"><div class=\"metric-label\">"+T("oc_fee")+"</div><div id=\"ocFee\" class=\"metric\">1%</div><div class=\"muted\">"+T("oc_fee_config")+"</div></div><div class=\"card onecoin-stat\"><div class=\"metric-label\">"+T("oc_exchange")+"</div><div class=\"metric\">P2P</div><div class=\"muted\">"+T("oc_fiat_rail")+"</div></div><div class=\"card onecoin-stat\"><div class=\"metric-label\">"+T("oc_official_price")+"</div><div id=\"ocPrice\" class=\"metric\">…</div><div class=\"muted\">"+T("oc_price_reference")+"</div></div></div>"+
"<div class=\"onecoin-tabs\"><button class=\"oc-tab active\" data-tab=\"wallet\">"+T("oc_wallet")+"</button><button class=\"oc-tab\" data-tab=\"exchange\">"+T("oc_tab_exchange")+"</button><button class=\"oc-tab\" data-tab=\"rewards\">"+T("oc_tab_rewards")+"</button><button class=\"oc-tab\" data-tab=\"tiers\">"+T("oc_tab_tiers")+"</button></div>"+
"<section id=\"oc-wallet\" class=\"oc-panel\"><div class=\"section panel\"><div class=\"section-head\"><h2>"+T("oc_wallet")+"</h2></div><div class=\"peer-form\"><input id=\"ocRecipient\" placeholder=\""+T("oc_recipient_ph")+"\"><input id=\"ocAmount\" type=\"number\" min=\"0.000000001\" step=\"0.000000001\" placeholder=\""+T("oc_amount_ph")+"\"><input id=\"ocMemo\" placeholder=\""+T("oc_memo_ph")+"\"><button class=\"primary\" id=\"ocSend\">"+T("oc_send")+"</button><button id=\"ocReceiveQr\">"+T("oc_receive")+"</button><button id=\"ocScanQr\">"+T("oc_scan")+"</button></div><div id=\"ocWalletState\" class=\"notice\">"+T("oc_wallet_notice")+"</div></div><div class=\"section panel\"><div class=\"section-head\"><h2>"+T("oc_transfer_title")+"</h2></div><div class=\"notice\">"+T("oc_transfer_notice")+"</div><div id=\"ocTransferBody\"></div><div class=\"peer-form\"><input id=\"ocTransferTo\" placeholder=\""+T("oc_transfer_to_ph")+"\" style=\"min-width:300px\"><input id=\"ocTransferAmount\" inputmode=\"numeric\" placeholder=\""+T("oc_transfer_amount_ph")+"\"><input id=\"ocTransferMemo\" placeholder=\""+T("oc_transfer_memo_ph")+"\"><button class=\"primary\" id=\"ocTransferSend\">"+T("oc_transfer_send")+"</button></div><div id=\"ocTransferState\" class=\"notice\">"+T("oc_transfer_loading")+"</div><label>"+T("oc_transfer_receipt_label")+"</label><textarea id=\"ocTransferReceipt\" rows=\"6\" style=\"width:100%\" placeholder=\""+T("oc_transfer_receipt_ph")+"\"></textarea><div class=\"peer-form\"><input id=\"ocTransferVerifier\" placeholder=\""+T("oc_transfer_verifier_ph")+"\" style=\"min-width:300px\"></div><div class=\"eco-actions\"><button id=\"ocTransferImport\">"+T("oc_transfer_import")+"</button><button id=\"ocTransferDeliver\">"+T("oc_transfer_deliver")+"</button><button id=\"ocTransferAttest\">"+T("oc_transfer_attest")+"</button><button id=\"ocTransferVerify\">"+T("oc_transfer_verify")+"</button></div><div id=\"ocTransferVerifyResult\"></div></div><div class=\"section panel\"><div class=\"section-head\"><h2>"+T("oc_wallet_cycle_title")+"</h2></div><div class=\"notice\">"+T("oc_wallet_ledger_note")+"</div><div id=\"ocWalletCycle\"></div></div></section>"+
"<section id=\"oc-exchange\" class=\"oc-panel\" hidden><div class=\"section panel\"><div class=\"section-head\"><h2>"+T("oc_create_offer")+"</h2></div><div class=\"peer-form\"><select id=\"ocSide\"><option value=\"sell\">"+T("oc_sell_onecoin")+"</option><option value=\"buy\">"+T("oc_buy_onecoin")+"</option></select><input id=\"ocOfferAmount\" type=\"number\" min=\"0.000000001\" step=\"0.000000001\" placeholder=\""+T("oc_amount_ph")+"\"><input id=\"ocPrice\" type=\"number\" min=\"0.01\" step=\"0.01\" placeholder=\""+T("oc_fiat_price_ph")+"\"><select id=\"ocCurrency\"><option>USD</option><option>EUR</option><option>AMD</option><option>GBP</option></select><select id=\"ocRail\"><option>ExternalPayment</option><option>BankTransfer</option><option>Cash</option></select><button class=\"primary\" id=\"ocOffer\">"+T("oc_publish_offer")+"</button></div><div id=\"ocExchangeState\" class=\"notice\">"+T("oc_exchange_notice")+"</div></div><div class=\"section panel\"><div class=\"section-head\"><h2>"+T("oc_offers")+"</h2></div><div id=\"ocOffers\"></div></div></section>"+
"<section id=\"oc-rewards\" class=\"oc-panel\" hidden><div class=\"section panel\"><div class=\"section-head\"><h2>"+T("oc_contrib_title")+"</h2></div><div class=\"notice\">"+T("oc_contrib_notice")+"</div><div id=\"ocContribState\" class=\"notice\">"+T("oc_contrib_loading")+"</div><div id=\"ocContribBody\"></div><div id=\"ocContribReceipts\"></div><div id=\"ocVerifierEnrollment\"></div><div id=\"ocContribCosign\"></div><div id=\"ocEpochBody\"></div><div class=\"eco-actions\"><button class=\"primary\" id=\"ocContribAccrue\">"+T("oc_contrib_accrue")+"</button><button id=\"ocContribSettle\">"+T("oc_contrib_settle")+"</button><button id=\"ocContribRefresh\">"+T("oc_contrib_refresh")+"</button><button id=\"ocContribReceiptExport\">"+T("oc_contrib_receipt_export")+"</button><button id=\"ocContribReceiptVerify\">"+T("oc_contrib_receipt_verify")+"</button><button id=\"ocContribReceiptImport\">"+T("oc_contrib_receipt_import")+"</button><input type=\"file\" id=\"ocContribReceiptImportFile\" accept=\".json,application/json\" hidden><button id=\"ocVerifierEnrollRequest\">"+T("oc_contrib_enroll_request")+"</button><input id=\"ocCosignVerifierKey\" placeholder=\""+T("oc_contrib_cosign_key_ph")+"\" style=\"min-width:260px\"><button id=\"ocContribCosignRequest\">"+T("oc_contrib_cosign_request")+"</button><button id=\"ocContribCosignExport\">"+T("oc_contrib_cosign_export")+"</button><button id=\"ocContribCosignImport\">"+T("oc_contrib_cosign_import")+"</button><input type=\"file\" id=\"ocContribCosignImportFile\" accept=\".json,application/json\" hidden></div></div><div class=\"section panel\"><div class=\"section-head\"><h2>"+T("oc_account_title")+"</h2></div><div class=\"notice\">"+T("oc_account_notice")+"</div><div id=\"ocAccountState\" class=\"notice\">"+T("oc_account_loading")+"</div><div id=\"ocAccountBody\"></div><h3>"+T("oc_enroll_title")+"</h3><div class=\"notice\">"+T("oc_enroll_notice")+"</div><div class=\"peer-form\"><select id=\"ocEnrollProject\"><option>AWEOS</option><option>AWE_OS_Cellkernel</option><option>33ID-</option></select><button class=\"primary\" id=\"ocEnrollInvite\">"+T("oc_enroll_invite_btn")+"</button><button id=\"ocEnrollAnnounce\">"+T("oc_enroll_announce_btn")+"</button></div><textarea id=\"ocEnrollText\" rows=\"6\" style=\"width:100%\" placeholder=\""+T("oc_enroll_text_ph")+"\"></textarea><div class=\"eco-actions\"><button id=\"ocEnrollBundle\">"+T("oc_enroll_bundle_btn")+"</button><button class=\"primary\" id=\"ocEnrollAssemble\">"+T("oc_enroll_assemble_btn")+"</button><button id=\"ocHolderConsent\">"+T("oc_holder_consent_btn")+"</button></div><div id=\"ocEnrollState\" class=\"notice\"></div></div><div class=\"section panel\"><div class=\"section-head\"><h2>"+T("oc_rewards_title")+"</h2></div><div class=\"notice\">"+T("oc_rewards_notice")+"</div><div class=\"onecoin-form-grid\"><input id=\"ocStorage\" type=\"number\" placeholder=\""+T("oc_storage_ph")+"\"><input id=\"ocCpu\" type=\"number\" placeholder=\""+T("oc_cpu_ph")+"\"><input id=\"ocRam\" type=\"number\" placeholder=\""+T("oc_ram_ph")+"\"><input id=\"ocGpu\" type=\"number\" placeholder=\""+T("oc_gpu_ph")+"\"><input id=\"ocBandwidth\" type=\"number\" placeholder=\""+T("oc_bw_ph")+"\"><input id=\"ocUsage\" type=\"number\" min=\"0\" max=\"100\" placeholder=\""+T("oc_usage_ph")+"\"></div><button class=\"primary\" id=\"ocCalc\">"+T("oc_calculate")+"</button><div id=\"ocCalcState\" class=\"notice\">"+T("oc_calc_state")+"</div></div></section>"+
"<section id=\"oc-tiers\" class=\"oc-panel\" hidden><div class=\"section panel\"><div class=\"section-head\"><h2>"+T("oc_tiers_title")+"</h2></div><div class=\"tier-list\">"+tiers.map(t=>"<div class=\"tier-row\"><div><b>"+esc(t[0])+"</b><small>"+T(t[1])+"</small></div><span>"+T(t[2])+"</span><strong>"+T(t[3])+"</strong></div>").join("")+"</div></div></section>";
bind();bindEnroll();loadWallet();loadOffers();renderOffers();loadOfficialPrice();loadContribution();loadReceipts();loadEnrollment();loadCosign();loadAccount();loadMonthlyCycle();loadTransfers();
}
function bind(){
document.querySelectorAll(".oc-tab").forEach(b=>b.onclick=()=>{document.querySelectorAll(".oc-tab").forEach(x=>x.classList.remove("active"));b.classList.add("active");document.querySelectorAll(".oc-panel").forEach(x=>x.hidden=true);document.getElementById("oc-"+b.dataset.tab).hidden=false});
const receiveBtn=document.getElementById("ocReceiveQr");
if(receiveBtn)receiveBtn.onclick=()=>showReceiveQr();
const scanBtn=document.getElementById("ocScanQr");
if(scanBtn)scanBtn.onclick=()=>scanToPay();
document.getElementById("ocSend").onclick=async()=>{const s=document.getElementById("ocWalletState"),recipient=document.getElementById("ocRecipient").value.trim(),amount=Number(document.getElementById("ocAmount").value);if(!recipient||!Number.isFinite(amount)||amount<=0){s.textContent=T("oc_send_required");return}try{const r=await post("/api/onebank/wallet/send",{recipient,amount_coins:amount,memo:document.getElementById("ocMemo").value.trim()});s.textContent=T("oc_send_ok",{id:(r.tx_id||"ok")});loadWallet()}catch(e){s.textContent=T("oc_send_fail",{message:e.message})}};
document.getElementById("ocOffer").onclick=async()=>{const s=document.getElementById("ocExchangeState"),amount=Number(document.getElementById("ocOfferAmount").value),price=Number(document.getElementById("ocPrice").value);if(amount<=0||price<=0){s.textContent=T("oc_offer_positive");return}const o={id:crypto.randomUUID(),side:document.getElementById("ocSide").value,amount,price,currency:document.getElementById("ocCurrency").value,rail:document.getElementById("ocRail").value,created_at:Date.now()};try{const r=await post("/api/onebank/exchange/offers",{offer:o});s.textContent=T("oc_offer_ok",{id:(r.offer_id||o.id)})}catch(_){offers.unshift(o);localStorage.setItem("awenet.onecoin.offers",JSON.stringify(offers));s.textContent=T("oc_offer_offline")}renderOffers()};
document.getElementById("ocCalc").onclick=async()=>{const storage=(Number(document.getElementById("ocStorage").value)||0)*1073741824,cpu=Number(document.getElementById("ocCpu").value)||0,ram=(Number(document.getElementById("ocRam").value)||0)*1073741824,gpu=Number(document.getElementById("ocGpu").value)||0,bw=(Number(document.getElementById("ocBandwidth").value)||0)*1099511627776,usage=Math.max(0,Math.min(100,Number(document.getElementById("ocUsage").value)||0));let tier="FREE";if(storage||cpu||ram||gpu||bw)tier="BASIC";if(storage>=100*107374182400&&cpu>=4&&ram>=8*1073741824&&bw>=1099511627776)tier="NET+";if(storage>=1099511627776&&cpu>=8&&ram>=16*1073741824&&gpu>=1)tier="NET PRO";const min=tier==="BASIC"?10:tier==="NET+"?45:0,score=storage/1048576+(ram/1048576)*4+cpu*1024+gpu*16384+bw/1048576,estimate=min+score*.001*(usage/100);document.getElementById("ocCalcState").textContent=T("oc_calc_result",{tier:tier,amount:estimate.toFixed(4)});try{await post("/api/onebank/contribution",{storage_bytes:Math.floor(storage),cpu_cores:cpu,ram_bytes:Math.floor(ram),gpu_units:gpu,bandwidth_bytes:Math.floor(bw),online_hours:24,node_count:(storage||cpu||ram||gpu||bw)?1:0,server_count:(storage||cpu||ram||gpu||bw)?1:0,uptime_bps:10000,utilization_bps:Math.round(usage*100)});loadWallet()}catch(_){}};
document.getElementById("ocContribRefresh").onclick=()=>{loadContribution();loadReceipts();loadEnrollment();loadCosign();loadMonthlyCycle()};
document.getElementById("ocContribSettle").onclick=async ev=>{const btn=ev.currentTarget,s=document.getElementById("ocContribState");btn.disabled=true;s.textContent=T("oc_contrib_settling");try{const r=await post("/api/contribution/settle",{});s.textContent=T("oc_contrib_settle_ok",{count:String(r.receipts_count??T("oc_contrib_unknown"))});await loadReceipts()}catch(e){s.textContent=T("oc_contrib_settle_fail",{message:contribErr(e)})}finally{btn.disabled=false}};
document.getElementById("ocContribReceiptExport").onclick=()=>{const s=document.getElementById("ocContribState");if(!lastReceiptsData||!(lastReceiptsData.receipts||[]).length){s.textContent=T("oc_contrib_receipt_none");return}const blob=new Blob([JSON.stringify(lastReceiptsData,null,2)],{type:"application/json"});const a=document.createElement("a");a.href=URL.createObjectURL(blob);a.download="awenet-contribution-receipts.json";a.click();URL.revokeObjectURL(a.href)};
document.getElementById("ocContribReceiptVerify").onclick=async ev=>{const btn=ev.currentTarget,s=document.getElementById("ocContribState");const receipts=(lastReceiptsData&&lastReceiptsData.receipts)||[];const latest=receipts[receipts.length-1];if(!latest){s.textContent=T("oc_contrib_receipt_none");return}btn.disabled=true;try{const r=await post("/api/contribution/receipts/verify",{receipt:latest,trusted_verifier_public_key_hex:latest.verifier_public_key});s.textContent=r.network_verified===true?T("oc_contrib_receipt_verify_network_ok"):r.valid===true?T("oc_contrib_receipt_verify_ok"):T("oc_contrib_receipt_verify_fail",{message:String(r.error??T("oc_contrib_unknown"))})}catch(e){s.textContent=T("oc_contrib_receipt_verify_fail",{message:contribErr(e)})}finally{btn.disabled=false}};
document.getElementById("ocContribReceiptImport").onclick=()=>document.getElementById("ocContribReceiptImportFile").click();
document.getElementById("ocContribReceiptImportFile").onchange=async ev=>{const file=ev.target.files&&ev.target.files[0];ev.target.value="";if(!file)return;const btn=document.getElementById("ocContribReceiptImport"),s=document.getElementById("ocContribState");let parsed;try{parsed=JSON.parse(await file.text())}catch(_){s.textContent=T("oc_contrib_receipt_import_bad_json");return}const receipts=extractReceiptsForImport(parsed);if(!receipts.length){s.textContent=T("oc_contrib_receipt_import_none");return}btn.disabled=true;s.textContent=T("oc_contrib_receipt_importing",{count:String(receipts.length)});let imported=0,rejected=0,firstError="";for(const receipt of receipts){try{await post("/api/contribution/receipts/import",{receipt});imported++}catch(e){rejected++;if(!firstError)firstError=contribErr(e)}}s.textContent=T("oc_contrib_receipt_import_done",{imported:String(imported),rejected:String(rejected)})+(firstError?" "+T("oc_contrib_receipt_import_first_error",{message:firstError}):"");await loadReceipts();btn.disabled=false};
document.getElementById("ocVerifierEnrollRequest").onclick=async ev=>{const btn=ev.currentTarget,s=document.getElementById("ocContribState");btn.disabled=true;try{await post("/api/verifier/enrollment/request",{});s.textContent=T("oc_contrib_enroll_pending");await loadEnrollment()}catch(e){s.textContent=T("oc_contrib_enroll_fail",{message:contribErr(e)})}finally{btn.disabled=false}};
document.getElementById("ocContribCosignRequest").onclick=async ev=>{const btn=ev.currentTarget,s=document.getElementById("ocContribState"),key=document.getElementById("ocCosignVerifierKey").value.trim().toLowerCase();if(!/^[0-9a-f]{64}$/.test(key)){s.textContent=T("oc_contrib_cosign_key_required");return}btn.disabled=true;s.textContent=T("oc_contrib_cosign_requesting");try{const r=await post("/api/contribution/cosign/request",{verifier_public_key_hex:key});s.textContent=r.network_verified===true?T("oc_contrib_cosign_ok"):T("oc_contrib_cosign_not_verified",{message:String(r.network_verification_error??T("oc_contrib_unknown"))});await loadCosign();await loadReceipts()}catch(e){let reason="",message=contribErr(e);try{const j=JSON.parse(e.message);reason=String(j.reason_code||"");message=String(j.error||message)}catch(_){}s.textContent=reason?T("oc_contrib_cosign_rejected",{reason,message}):T("oc_contrib_cosign_fail",{message})}finally{btn.disabled=false}};
document.getElementById("ocContribCosignExport").onclick=()=>{const s=document.getElementById("ocContribState");if(!lastCosignData||!(lastCosignData.cosigned_receipts||[]).length){s.textContent=T("oc_contrib_cosign_export_none");return}const blob=new Blob([JSON.stringify(lastCosignData,null,2)],{type:"application/json"});const a=document.createElement("a");a.href=URL.createObjectURL(blob);a.download="awenet-cosigned-receipts.json";a.click();URL.revokeObjectURL(a.href)};
document.getElementById("ocContribCosignImport").onclick=()=>document.getElementById("ocContribCosignImportFile").click();
document.getElementById("ocContribCosignImportFile").onchange=async ev=>{const file=ev.target.files&&ev.target.files[0];ev.target.value="";if(!file)return;const btn=document.getElementById("ocContribCosignImport"),s=document.getElementById("ocContribState");let parsed;try{parsed=JSON.parse(await file.text())}catch(_){s.textContent=T("oc_contrib_receipt_import_bad_json");return}const items=extractCosignedForImport(parsed);if(!items.length){s.textContent=T("oc_contrib_cosign_import_none");return}btn.disabled=true;s.textContent=T("oc_contrib_cosign_importing",{count:String(items.length)});let imported=0,rejected=0,firstError="";for(const cosigned_receipt of items){try{await post("/api/contribution/cosign/import",{cosigned_receipt});imported++}catch(e){rejected++;if(!firstError)firstError=contribErr(e)}}s.textContent=T("oc_contrib_cosign_import_done",{imported:String(imported),rejected:String(rejected)})+(firstError?" "+T("oc_contrib_receipt_import_first_error",{message:firstError}):"");await loadCosign();btn.disabled=false};
document.getElementById("ocContribAccrue").onclick=async ev=>{const btn=ev.currentTarget,s=document.getElementById("ocContribState");btn.disabled=true;s.textContent=T("oc_contrib_accruing");try{const r=await post("/api/contribution/accrue",{});s.textContent=T("oc_contrib_accrued_ok",{atoms:String(r.accrued_total_testnet_atoms??T("oc_contrib_unknown")),entries:String(r.accrued_entries??T("oc_contrib_unknown"))});await loadContribution(true);loadMonthlyCycle()}catch(e){s.textContent=T("oc_contrib_accrue_fail",{message:contribErr(e)})}finally{btn.disabled=false}};
/* Testnet coin transfer send/import. One idempotency key per form
   state: editing any field mints a fresh key, while a retry of the
   same untouched form reuses it, so a lost response cannot debit
   twice (the node returns the original receipt). */
let transferKey=null;
["ocTransferTo","ocTransferAmount","ocTransferMemo"].forEach(id=>{const el=document.getElementById(id);if(el)el.oninput=()=>{transferKey=null}});
document.getElementById("ocTransferSend").onclick=async ev=>{const btn=ev.currentTarget,s=document.getElementById("ocTransferState"),to=document.getElementById("ocTransferTo").value.trim().toLowerCase(),amount=document.getElementById("ocTransferAmount").value.trim(),memo=document.getElementById("ocTransferMemo").value.trim();if(!/^[0-9a-f]{64}$/.test(to)||!/^[0-9]+$/.test(amount)||BigInt(amount)<=0n){s.textContent=T("oc_transfer_required");return}if(!transferKey)transferKey=(crypto.randomUUID?crypto.randomUUID():"ui-"+Date.now()+"-"+Math.random());btn.disabled=true;s.textContent=T("oc_transfer_sending");try{const r=await post("/api/wallet/transfer",{to_wallet:to,amount_testnet_atoms:amount,idempotency_key:transferKey,memo});transferKey=null;document.getElementById("ocTransferReceipt").value=JSON.stringify(r.receipt,null,2);const deliveryKey=r.delivery_status==="credited_by_recipient"?"oc_transfer_delivery_credited":r.delivery_status==="already_imported_by_recipient"?"oc_transfer_delivery_already":r.delivery_status==="recipient_not_connected"?"oc_transfer_delivery_not_connected":"oc_transfer_delivery_failed";s.textContent=T(r.idempotent_replay===true?"oc_transfer_replayed":"oc_transfer_sent_ok",{id:String((r.receipt&&r.receipt.transfer_id)||"").slice(0,16)+"…"})+" "+T(deliveryKey)+(r.network_verified===true?" "+T("oc_transfer_trust_attested"):" "+T("oc_transfer_trust_unverified"));await loadTransfers(true)}catch(e){s.textContent=T("oc_transfer_fail",{message:contribErr(e)})}finally{btn.disabled=false}};
function transferIdFromReceiptBox(){try{const parsed=JSON.parse(document.getElementById("ocTransferReceipt").value);const receipt=parsed&&parsed.receipt?parsed.receipt:parsed;return receipt&&typeof receipt.transfer_id==="string"?receipt.transfer_id:null}catch(_){return null}}
document.getElementById("ocTransferDeliver").onclick=async ev=>{const btn=ev.currentTarget,s=document.getElementById("ocTransferState"),transferId=transferIdFromReceiptBox();if(!transferId){s.textContent=T("oc_transfer_deliver_fail",{message:T("oc_contrib_receipt_import_bad_json")});return}btn.disabled=true;try{const r=await post("/api/wallet/transfers/deliver",{transfer_id:transferId});s.textContent=T("oc_transfer_deliver_ok",{status:String(r.delivery_status??T("oc_contrib_unknown"))})+(r.network_verified===true?" "+T("oc_transfer_trust_attested"):" "+T("oc_transfer_trust_unverified"));await loadTransfers(true)}catch(e){s.textContent=T("oc_transfer_deliver_fail",{message:contribErr(e)})}finally{btn.disabled=false}};
document.getElementById("ocTransferAttest").onclick=async ev=>{const btn=ev.currentTarget,s=document.getElementById("ocTransferState"),transferId=transferIdFromReceiptBox(),verifier=document.getElementById("ocTransferVerifier").value.trim().toLowerCase();if(!transferId||!/^[0-9a-f]{64}$/.test(verifier)){s.textContent=T("oc_transfer_attest_fail",{message:T("oc_transfer_attest_required")});return}btn.disabled=true;s.textContent=T("oc_transfer_attesting");try{const r=await post("/api/wallet/transfers/attest",{transfer_id:transferId,verifier_public_key_hex:verifier});s.textContent=(r.network_verified===true?T("oc_transfer_attest_ok"):T("oc_transfer_attest_not_verified",{message:String(r.network_verification_error??T("oc_contrib_unknown"))}));await loadTransfers(true)}catch(e){s.textContent=T("oc_transfer_attest_fail",{message:contribErr(e)})}finally{btn.disabled=false}};
document.getElementById("ocTransferImport").onclick=async ev=>{const btn=ev.currentTarget,s=document.getElementById("ocTransferState");let receipt;try{const parsed=JSON.parse(document.getElementById("ocTransferReceipt").value);receipt=parsed&&parsed.receipt?parsed.receipt:parsed}catch(_){s.textContent=T("oc_transfer_import_fail",{message:T("oc_contrib_receipt_import_bad_json")});return}btn.disabled=true;try{const r=await post("/api/wallet/transfers/import",{receipt});s.textContent=T("oc_transfer_import_ok",{count:String((r.receipt&&r.receipt.amount_testnet_atoms)??T("oc_contrib_unknown"))})+" "+(r.receipt&&r.receipt.network_verified===true?T("oc_transfer_trust_attested"):T("oc_transfer_trust_unverified"));await loadTransfers(true)}catch(e){s.textContent=T("oc_transfer_import_fail",{message:contribErr(e)})}finally{btn.disabled=false}};
document.getElementById("ocTransferVerify").onclick=async ev=>{const btn=ev.currentTarget,s=document.getElementById("ocTransferState"),box=document.getElementById("ocTransferVerifyResult");let receipt;try{const parsed=JSON.parse(document.getElementById("ocTransferReceipt").value);receipt=parsed&&parsed.receipt?parsed.receipt:parsed}catch(_){box.innerHTML="";s.textContent=T("oc_transfer_verify_fail",{message:T("oc_contrib_receipt_import_bad_json")});return}btn.disabled=true;try{const r=await post("/api/wallet/transfers/verify",{receipt});box.innerHTML=renderTransferVerifyHtml(r)}catch(e){box.innerHTML="";s.textContent=T("oc_transfer_verify_fail",{message:contribErr(e)})}finally{btn.disabled=false}};
}
async function loadWallet(){try{const d=await get("/api/onebank/wallet");document.getElementById("ocBalance").textContent=fmt(d.balance_coins||0);document.getElementById("ocOwner").textContent=d.awe_id||T("oc_aweid_unavailable");document.getElementById("ocTier").textContent=d.tier||"FREE";document.getElementById("ocContribution").textContent=d.resource_score!=null?T("oc_score",{score:d.resource_score}):T("oc_contribution_unavailable");document.getElementById("ocFee").textContent=((d.fee_bps||100)/100)+"%"}catch(_){document.getElementById("ocBalance").textContent=T("oc_ledger_offline");document.getElementById("ocOwner").textContent=T("oc_start_node");document.getElementById("ocTier").textContent="FREE"}}
async function loadOfficialPrice(){try{const d=await get("/api/onecoin/price");const el=document.getElementById("ocPrice");if(el)el.textContent="$"+((d.official_price_usd_cents||0)/100).toFixed(2)}catch(_){const el=document.getElementById("ocPrice");if(el)el.textContent=T("oc_price_unavailable")}}
/* Measured contribution accounting (GET /api/contribution,
   POST /api/contribution/accrue). Testnet accrual only: the panel shows
   the server's own network/payout labels verbatim (escaped), never a
   ONECOIN balance, and shows no numbers at all when the node is
   unreachable or a signal was not measured. */
function contribErr(e){try{const j=JSON.parse(e.message);return String(j.error||e.message)}catch(_){return String(e&&e.message||e)}}
function contribMeasured(v,unitKey){return v==null?T("oc_contrib_not_measured"):T(unitKey,{count:esc(v)})}
function contribAtoms(v){return v==null?T("oc_contrib_unknown"):T("oc_contrib_atoms",{count:esc(v)})}
function renderContributionHtml(d){
const m=d.measured||{},p=d.accrual_preview,entries=Array.isArray(d.recent_entries)?d.recent_entries:[];
const spendable=d.is_spendable_balance===true?T("oc_contrib_spendable_yes"):d.is_spendable_balance===false?T("oc_contrib_not_spendable"):T("oc_contrib_unknown");
const period=(m.period_start_unix==null||m.period_end_unix==null)?T("oc_contrib_not_measured"):esc(new Date(Number(m.period_start_unix)*1000).toLocaleString())+" – "+esc(new Date(Number(m.period_end_unix)*1000).toLocaleString());
let html="<div class=\"kv-grid\">"+
"<span>"+T("oc_contrib_network")+"</span><b>"+esc(d.network??T("oc_contrib_unknown"))+"</b>"+
"<span>"+T("oc_contrib_payout_status")+"</span><b>"+esc(d.payout_status??T("oc_contrib_unknown"))+"</b>"+
"<span>"+T("oc_contrib_spendable")+"</span><b>"+spendable+"</b>"+
"<span>"+T("oc_contrib_node")+"</span><b style=\"word-break:break-all\">"+esc(d.node??T("oc_contrib_unknown"))+"</b>"+
"<span>"+T("oc_contrib_period")+"</span><b>"+period+"</b>"+
"<span>"+T("oc_contrib_stored")+"</span><b>"+contribMeasured(m.stored_bytes_confirmed,"oc_contrib_bytes")+"</b>"+
"<span>"+T("oc_contrib_served")+"</span><b>"+contribMeasured(m.bytes_served,"oc_contrib_bytes")+"</b>"+
"<span>"+T("oc_contrib_uptime")+"</span><b>"+contribMeasured(m.uptime_seconds,"oc_contrib_seconds")+"</b></div>";
html+="<h3>"+T("oc_contrib_preview")+"</h3>"+(p?"<div class=\"kv-grid\">"+
"<span>"+T("oc_contrib_storage_atoms")+"</span><b>"+contribAtoms(p.storage_atoms)+"</b>"+
"<span>"+T("oc_contrib_bandwidth_atoms")+"</span><b>"+contribAtoms(p.bandwidth_atoms)+"</b>"+
"<span>"+T("oc_contrib_uptime_atoms")+"</span><b>"+contribAtoms(p.uptime_atoms)+"</b>"+
"<span>"+T("oc_contrib_total_atoms")+"</span><b>"+contribAtoms(p.total_atoms)+"</b></div>"
:"<div class=\"empty\">"+T("oc_contrib_preview_unavailable",{message:esc(d.accrual_preview_error??T("oc_contrib_unknown"))})+"</div>");
html+="<h3>"+T("oc_contrib_recent")+"</h3><div class=\"kv-grid\">"+
"<span>"+T("oc_contrib_accrued_total")+"</span><b>"+contribAtoms(d.accrued_total_testnet_atoms)+"</b>"+
"<span>"+T("oc_contrib_entries")+"</span><b>"+esc(d.accrued_entries??T("oc_contrib_unknown"))+"</b></div>";
html+=entries.length?entries.map(e=>"<div class=\"task-card\"><div class=\"task-meta\"><span style=\"word-break:break-all\">"+esc(String(e.entry_id??"").slice(0,16))+"…</span><span>"+esc(e.network??T("oc_contrib_unknown"))+"</span><span>"+esc(e.payout_status??T("oc_contrib_unknown"))+"</span><span>"+contribAtoms(e.breakdown&&e.breakdown.total_atoms)+"</span></div></div>").join("")
:"<div class=\"empty\">"+T("oc_contrib_empty")+"</div>";
return html;
}
async function loadContribution(keepState){
const body=document.getElementById("ocContribBody"),s=document.getElementById("ocContribState");
if(!body||!s)return;
if(!keepState)s.textContent=T("oc_contrib_loading");
try{const d=await get("/api/contribution");body.innerHTML=renderContributionHtml(d);if(!keepState)s.textContent=T("oc_contrib_notice")}
catch(e){body.innerHTML="";s.textContent=T("oc_contrib_offline",{message:contribErr(e)})}
}
/* 33ID one account (GET /api/account/aggregation): renders the signed
   manifest the node actually issued -- enrolled projects from its
   enrollments, the rest honestly not enrolled. Status is shown
   verbatim (linked-local-only); nothing here claims approval or
   authentication, and an unreachable node shows no account at all. */
const ACCOUNT_PROJECTS=["AWENET","AWEOS","AWE_OS_Cellkernel","33ID-"];
function renderAccountHtml(d){
const enrolled=new Set((Array.isArray(d.enrollments)?d.enrollments:[]).map(e=>e&&e.project));
let html="<div class=\"kv-grid\">"+
"<span>"+T("oc_account_id")+"</span><b style=\"word-break:break-all\">"+esc(d.accountId??T("oc_account_unknown"))+"</b>"+
"<span>"+T("oc_account_status")+"</span><b>"+esc(d.status??T("oc_account_unknown"))+"</b>"+
"<span>"+T("oc_account_expires")+"</span><b>"+esc(d.expiresAt??T("oc_account_unknown"))+"</b></div>";
if(d.holderConsent)html+="<div class=\"notice\">"+esc(T("oc_holder_consent_state",{status:d.holderConsent.status??T("oc_account_unknown"),projects:(d.holderConsent.approvedProjects||[]).join(", ")}))+"</div>";
html+=ACCOUNT_PROJECTS.map(name=>"<div class=\"task-card\"><div class=\"task-meta\"><span>"+esc(name)+"</span><span>"+(enrolled.has(name)?T("oc_account_enrolled"):T("oc_account_missing"))+"</span></div></div>").join("");
return html;
}
async function loadAccount(){
const body=document.getElementById("ocAccountBody"),s=document.getElementById("ocAccountState");
if(!body||!s)return;
s.textContent=T("oc_account_loading");
try{const d=await get("/api/account/aggregation");body.innerHTML=renderAccountHtml(d);s.textContent=T("oc_account_notice")}
catch(e){body.innerHTML="";s.textContent=T("oc_account_offline",{message:contribErr(e)})}
}
/* Cross-program enrollment exchange (POST /api/account/enrollment/
   invite|bundle|assemble): the holder invites another program, that
   program's key consents (bundle), the holder countersigns. The
   invite/holder enrollment from this node are kept in memory for
   the assemble step; the announcement for the bundle step must be
   fetched BEFORE the holder issues its invite, so it covers the
   invite window. Everything stays linked-local-only, approved 0. */
let enrollInvite=null,enrollHolder=null,enrollAnnouncement=null;
function enrollState(msg){const s=document.getElementById("ocEnrollState");if(s)s.textContent=msg}
function enrollText(){return document.getElementById("ocEnrollText")}
function bindEnroll(){
const inviteBtn=document.getElementById("ocEnrollInvite");
if(inviteBtn)inviteBtn.onclick=async()=>{try{const project=document.getElementById("ocEnrollProject").value;const r=await post("/api/account/enrollment/invite",{project});enrollInvite=r.invite;enrollHolder=r.holder_enrollment;enrollText().value=JSON.stringify(r.invite,null,2);enrollState(T("oc_enroll_invite_ok",{project}))}catch(e){enrollState(T("oc_enroll_fail",{message:contribErr(e)}))}};
const annBtn=document.getElementById("ocEnrollAnnounce");
if(annBtn)annBtn.onclick=async()=>{try{enrollAnnouncement=await get("/api/identity/announcement");enrollText().value=JSON.stringify(enrollAnnouncement,null,2);enrollState(T("oc_enroll_announce_ok"))}catch(e){enrollState(T("oc_enroll_fail",{message:contribErr(e)}))}};
const bundleBtn=document.getElementById("ocEnrollBundle");
if(bundleBtn)bundleBtn.onclick=async()=>{if(!enrollAnnouncement){enrollState(T("oc_enroll_announce_first"));return}let invite;try{invite=JSON.parse(enrollText().value)}catch(_){enrollState(T("oc_enroll_parse_fail"));return}try{const bundle=await post("/api/account/enrollment/bundle",{invite,announcement:enrollAnnouncement});enrollText().value=JSON.stringify(bundle,null,2);enrollState(T("oc_enroll_bundle_ok"))}catch(e){enrollState(T("oc_enroll_fail",{message:contribErr(e)}))}};
const hcBtn=document.getElementById("ocHolderConsent");
if(hcBtn)hcBtn.onclick=async()=>{let manifest;try{manifest=JSON.parse(enrollText().value)}catch(_){enrollState(T("oc_enroll_parse_fail"));return}try{const approved=await post("/api/account/holder-consent",{manifest});const body=document.getElementById("ocAccountBody");if(body)body.innerHTML=renderAccountHtml(approved);enrollText().value=JSON.stringify(approved,null,2);enrollState(T("oc_holder_consent_ok"))}catch(e){enrollState(T("oc_enroll_fail",{message:contribErr(e)}))}};
const asmBtn=document.getElementById("ocEnrollAssemble");
if(asmBtn)asmBtn.onclick=async()=>{if(!enrollInvite||!enrollHolder){enrollState(T("oc_enroll_invite_first"));return}let bundle;try{bundle=JSON.parse(enrollText().value)}catch(_){enrollState(T("oc_enroll_parse_fail"));return}try{const manifest=await post("/api/account/enrollment/assemble",{invite:enrollInvite,bundle,holder_enrollments:[enrollHolder]});const body=document.getElementById("ocAccountBody");if(body)body.innerHTML=renderAccountHtml(manifest);enrollText().value=JSON.stringify(manifest,null,2);enrollState(T("oc_enroll_assemble_ok"))}catch(e){enrollState(T("oc_enroll_fail",{message:contribErr(e)}))}};
}
/* Settlement receipts (GET /api/contribution/receipts,
   POST /api/contribution/settle): signed testnet evidence for an
   accrued period. network_verified is shown only when the node
   reports the latest receipt verified against the approved-verifier
   registry; self-signed/unapproved receipts say "not
   network-verified" verbatim and are never upgraded here. */
/* Receipt import file shapes: the export bundle ({receipts:[...]}),
   a wrapped single receipt ({receipt:{...}}), or one bare receipt.
   Anything else yields no receipts and imports nothing; the node
   still decides per receipt (approved-verifier network check). */
function extractReceiptsForImport(parsed){
if(!parsed||typeof parsed!=="object"||Array.isArray(parsed))return[];
if(Array.isArray(parsed.receipts))return parsed.receipts.filter(r=>r&&typeof r==="object"&&!Array.isArray(r));
if(parsed.receipt&&typeof parsed.receipt==="object"&&!Array.isArray(parsed.receipt))return[parsed.receipt];
if(typeof parsed.receipt_id==="string"&&parsed.receipt_id)return[parsed];
return[];
}
function renderReceiptsHtml(d){
const receipts=Array.isArray(d.receipts)?d.receipts:[];
const latest=receipts.length?receipts[receipts.length-1]:null;
const verified=(latest&&latest.network_verified===true)||d.network_verified===true?T("oc_contrib_network_verified"):T("oc_contrib_not_network_verified");
let html="<h3>"+T("oc_contrib_receipts_title")+"</h3><div class=\"kv-grid\">"+
"<span>"+T("oc_contrib_network")+"</span><b>"+esc(d.network??T("oc_contrib_unknown"))+"</b>"+
"<span>"+T("oc_contrib_payout_status")+"</span><b>"+esc(d.payout_status??T("oc_contrib_unknown"))+"</b>"+
"<span>"+T("oc_contrib_receipts_count")+"</span><b>"+esc(d.receipts_count??receipts.length)+"</b>"+
"<span>"+T("oc_contrib_verifier_kind")+"</span><b>"+esc((latest&&latest.verifier_kind)??d.verifier_kind??T("oc_contrib_unknown"))+"</b>"+
"<span>"+T("oc_contrib_spendable")+"</span><b>"+(d.is_spendable_balance===false?T("oc_contrib_not_spendable"):T("oc_contrib_unknown"))+"</b>"+
"<span>network_verified</span><b>"+verified+"</b>"+
"<span>"+T("oc_contrib_trust_level")+"</span><b>"+esc((latest&&latest.trust_level)??T("oc_contrib_unknown"))+"</b></div>";
html+=latest?"<div class=\"kv-grid\">"+
"<span>"+T("oc_contrib_receipt_latest")+"</span><b style=\"word-break:break-all\">"+esc(String(latest.receipt_id??"").slice(0,16))+"…</b>"+
"<span>"+T("oc_contrib_total_atoms")+"</span><b>"+contribAtoms(latest.breakdown&&latest.breakdown.total_atoms)+"</b>"+
"<span>"+T("oc_contrib_receipt_status")+"</span><b>"+esc(latest.verification_status??T("oc_contrib_unknown"))+"</b>"+
"<span>"+T("oc_contrib_receipt_expires")+"</span><b>"+(latest.expires_at_unix==null?T("oc_contrib_unknown"):esc(new Date(Number(latest.expires_at_unix)*1000).toLocaleString()))+"</b></div>"
:"<div class=\"empty\">"+T("oc_contrib_receipts_empty")+"</div>";
return html;
}
async function loadReceipts(){
const box=document.getElementById("ocContribReceipts");
if(!box)return;
try{const d=await get("/api/contribution/receipts");lastReceiptsData=d;box.innerHTML=renderReceiptsHtml(d)}
catch(e){box.innerHTML="<div class=\"empty\">"+esc(T("oc_contrib_receipts_unavailable",{message:contribErr(e)}))+"</div>"}
}
/* Verifier enrollment (GET /api/verifier/enrollment,
   POST /api/verifier/enrollment/request): approval state verbatim
   from the node. Pending/rejected/not_approved are shown as-is and
   never dressed up as approved; only approved_active means this
   node's receipts can be network-verified by others. */
function renderEnrollmentHtml(d){
return "<h3>"+T("oc_contrib_enrollment_title")+"</h3><div class=\"kv-grid\">"+
"<span>"+T("oc_contrib_network")+"</span><b>"+esc(d.network??T("oc_contrib_unknown"))+"</b>"+
"<span>"+T("oc_contrib_payout_status")+"</span><b>"+esc(d.payout_status??T("oc_contrib_unknown"))+"</b>"+
"<span>"+T("oc_contrib_approval_status")+"</span><b>"+esc(d.local_approval_status??T("oc_contrib_unknown"))+"</b>"+
"<span>"+T("oc_contrib_certificate_status")+"</span><b>"+esc(d.local_certificate_status??T("oc_contrib_unknown"))+"</b>"+
"<span>"+T("oc_contrib_certificate_expires")+"</span><b>"+esc(d.local_certificate_expires_at_unix??T("oc_contrib_unknown"))+"</b>"+
"<span>"+T("oc_contrib_active_verifiers")+"</span><b>"+esc(d.active_verifiers??T("oc_contrib_unknown"))+"</b>"+
"<span>"+T("oc_contrib_pending_requests")+"</span><b>"+esc(d.pending_requests??T("oc_contrib_unknown"))+"</b>"+
"<span>"+T("oc_contrib_spendable")+"</span><b>"+(d.is_spendable_balance===false?T("oc_contrib_not_spendable"):T("oc_contrib_unknown"))+"</b></div>";
}
async function loadEnrollment(){
const box=document.getElementById("ocVerifierEnrollment");
if(!box)return;
try{const d=await get("/api/verifier/enrollment");box.innerHTML=renderEnrollmentHtml(d)}
catch(e){box.innerHTML="<div class=\"empty\">"+esc(T("oc_contrib_enrollment_unavailable",{message:contribErr(e)}))+"</div>"}
}
/* Co-signed receipt import file shapes: the export bundle
   ({cosigned_receipts:[{cosigned_receipt:{...}},...]} as returned
   by GET /api/contribution/cosign), a wrapped single item
   ({cosigned_receipt:{...}}), or one bare CoSignedReceipt
   (cosign_id + embedded receipt + signature). Anything else yields
   nothing and imports nothing; the node still decides per item
   (approved-verifier network check, fail closed). */
function extractCosignedForImport(parsed){
const bare=r=>r&&typeof r==="object"&&!Array.isArray(r)&&typeof r.cosign_id==="string"&&!!r.cosign_id&&r.receipt&&typeof r.receipt==="object"&&!Array.isArray(r.receipt)&&typeof r.signature==="string"&&!!r.signature;
if(!parsed||typeof parsed!=="object"||Array.isArray(parsed))return[];
if(Array.isArray(parsed.cosigned_receipts))return parsed.cosigned_receipts.map(x=>x&&typeof x==="object"&&!Array.isArray(x)&&bare(x.cosigned_receipt)?x.cosigned_receipt:bare(x)?x:null).filter(Boolean);
if(bare(parsed.cosigned_receipt))return[parsed.cosigned_receipt];
if(bare(parsed))return[parsed];
return[];
}
/* Remote verifier co-signing (GET /api/contribution/cosign,
   POST /api/contribution/cosign/request): the co-signature state
   verbatim from the node. remote_co_signed + network_verified is
   shown only when the node re-verified against the approved
   registry; self-signed/unapproved stays not network-verified. */
function renderCosignHtml(d){
const items=Array.isArray(d.cosigned_receipts)?d.cosigned_receipts:[];
const latest=items.length?items[items.length-1]:null;
const verified=(latest&&latest.network_verified===true)||d.network_verified===true?T("oc_contrib_network_verified"):T("oc_contrib_not_network_verified");
let html="<h3>"+T("oc_contrib_cosign_title")+"</h3><div class=\"notice\">"+T("oc_contrib_cosign_notice")+"</div><div class=\"kv-grid\">"+
"<span>"+T("oc_contrib_network")+"</span><b>"+esc(d.network??T("oc_contrib_unknown"))+"</b>"+
"<span>"+T("oc_contrib_payout_status")+"</span><b>"+esc(d.payout_status??T("oc_contrib_unknown"))+"</b>"+
"<span>"+T("oc_contrib_cosign_count")+"</span><b>"+esc(d.cosigned_count??items.length)+"</b>"+
"<span>"+T("oc_contrib_trust_level")+"</span><b>"+esc((latest&&latest.trust_level)??"self_signed_local")+"</b>"+
"<span>"+T("oc_contrib_spendable")+"</span><b>"+(d.is_spendable_balance===false?T("oc_contrib_not_spendable"):T("oc_contrib_unknown"))+"</b>"+
"<span>network_verified</span><b>"+verified+"</b></div>";
html+=latest?"<div class=\"kv-grid\">"+
"<span>"+T("oc_contrib_co_signer")+"</span><b style=\"word-break:break-all\">"+esc(String(latest.co_signer??"").slice(0,16))+"…</b>"+
"<span>"+T("oc_contrib_receipt_expires")+"</span><b>"+(latest.expires_at_unix==null?T("oc_contrib_unknown"):esc(new Date(Number(latest.expires_at_unix)*1000).toLocaleString()))+"</b></div>"
:"<div class=\"empty\">"+T("oc_contrib_cosign_empty")+"</div>";
return html;
}
async function loadCosign(){
const box=document.getElementById("ocContribCosign");
if(!box)return;
try{const d=await get("/api/contribution/cosign");lastCosignData=d;box.innerHTML=renderCosignHtml(d)}
catch(e){box.innerHTML="<div class=\"empty\">"+esc(T("oc_contrib_cosign_unavailable",{message:contribErr(e)}))+"</div>"}
}
/* Monthly coin cycle (GET /api/contribution/epochs): UTC
   calendar-month epochs summed from real measured accrual entries,
   plus the payout schedule simulation. Stage/payout labels are the
   server's verbatim strings (escaped); a simulation row is never
   rendered as paid, and an unreachable node shows no totals. */
function epochDate(v){return v==null?T("oc_contrib_unknown"):esc(new Date(Number(v)*1000).toLocaleString())}
function renderEpochsHtml(d){
const epochs=Array.isArray(d.epochs)?d.epochs:[],schedule=Array.isArray(d.payout_schedule_simulation)?d.payout_schedule_simulation:[];
let html="<h3>"+T("oc_epoch_title")+"</h3><div class=\"notice\">"+T("oc_epoch_notice")+"</div><div class=\"kv-grid\">"+
"<span>"+T("oc_contrib_network")+"</span><b>"+esc(d.network??T("oc_contrib_unknown"))+"</b>"+
"<span>"+T("oc_contrib_payout_status")+"</span><b>"+esc(d.payout_status??T("oc_contrib_unknown"))+"</b>"+
"<span>"+T("oc_contrib_spendable")+"</span><b>"+(d.is_spendable_balance===false?T("oc_contrib_not_spendable"):T("oc_contrib_unknown"))+"</b>"+
"<span>"+T("oc_epoch_current")+"</span><b>"+esc(d.current_epoch??T("oc_contrib_unknown"))+"</b>"+
"<span>"+T("oc_epoch_closes")+"</span><b>"+epochDate(d.current_epoch_end_unix)+"</b></div>";
html+=epochs.map(e=>"<div class=\"task-card\"><div class=\"task-meta\"><span><b>"+esc(e.epoch??T("oc_contrib_unknown"))+"</b></span><span>"+esc(e.status??T("oc_contrib_unknown"))+"</span><span>"+T("oc_epoch_entries")+": "+esc(e.entries??T("oc_contrib_unknown"))+"</span><span>"+T("oc_epoch_straddling")+": "+esc(e.straddling_entries??T("oc_contrib_unknown"))+"</span><span>"+T("oc_epoch_total")+": "+contribAtoms(e.total_testnet_atoms)+"</span><span>"+T("oc_epoch_served")+": "+contribMeasured(e.measured_bytes_served_total,"oc_contrib_bytes")+"</span><span>"+T("oc_epoch_uptime_total")+": "+contribMeasured(e.measured_uptime_seconds_total,"oc_contrib_seconds")+"</span><span>"+T("oc_epoch_stored_max")+": "+contribMeasured(e.stored_bytes_confirmed_max,"oc_contrib_bytes")+"</span></div></div>").join("");
html+="<h3>"+T("oc_epoch_schedule_title")+"</h3>";
html+=schedule.map(r=>"<div class=\"task-card\"><div class=\"task-meta\"><span><b>"+esc(r.epoch??T("oc_contrib_unknown"))+"</b></span><span>"+T("oc_epoch_stage")+": "+esc(r.stage??T("oc_contrib_unknown"))+"</span><span>"+T("oc_epoch_simulated_payout")+": "+epochDate(r.simulated_payout_unix)+"</span><span>"+T("oc_epoch_sim_amount")+": "+contribAtoms(r.amount_testnet_atoms)+"</span><span>"+esc(r.payout_status??T("oc_contrib_unknown"))+"</span><span>"+(r.is_paid===false&&r.is_simulation===true?T("oc_epoch_not_paid"):T("oc_contrib_unknown"))+"</span></div></div>").join("");
return html;
}
/* Wallet completion: the real ONECOIN ledger balance (GET
   /api/onebank/wallet, atoms verbatim) shown next to — never added
   to — the separate testnet accrual and its simulated payout.
   Either source failing shows that half as unavailable with no
   invented numbers. */
function renderWalletCycleHtml(w,e){
if(!w)return "<div class=\"empty\">"+T("oc_wallet_cycle_unavailable",{message:T("oc_contrib_unknown")})+"</div>";
const next=e&&e.next_simulated_payout?e.next_simulated_payout:null;
return "<div class=\"kv-grid\">"+
"<span>"+T("oc_wallet_ledger_balance")+"</span><b>"+(w.balance_atoms==null?T("oc_contrib_unknown"):T("oc_wallet_balance_atoms",{count:esc(w.balance_atoms)}))+"</b>"+
"<span>"+T("oc_contrib_node")+"</span><b style=\"word-break:break-all\">"+esc(w.awe_id??T("oc_contrib_unknown"))+"</b>"+
"<span>"+T("oc_tier")+"</span><b>"+esc(w.tier??T("oc_contrib_unknown"))+"</b>"+
"<span>"+T("oc_wallet_testnet_accrued")+"</span><b>"+(e?contribAtoms(e.total_accrued_testnet_atoms)+" · "+esc(e.payout_status??T("oc_contrib_unknown")):T("oc_contrib_unknown"))+"</b>"+
"<span>"+T("oc_epoch_current")+"</span><b>"+(e?esc(e.current_epoch??T("oc_contrib_unknown")):T("oc_contrib_unknown"))+"</b>"+
"<span>"+T("oc_wallet_next_simulated")+"</span><b>"+(next?epochDate(next.simulated_payout_unix)+" · "+esc(next.stage??T("oc_contrib_unknown"))+" · "+T("oc_epoch_not_paid"):T("oc_contrib_unknown"))+"</b></div>";
}
async function loadMonthlyCycle(){
const epochBox=document.getElementById("ocEpochBody"),walletBox=document.getElementById("ocWalletCycle");
let epochs=null,wallet=null,epochErr=null,walletErr=null;
try{epochs=await get("/api/contribution/epochs")}catch(err){epochErr=err}
try{wallet=await get("/api/onebank/wallet")}catch(err){walletErr=err}
if(epochBox)epochBox.innerHTML=epochs?renderEpochsHtml(epochs):"<div class=\"empty\">"+esc(T("oc_epoch_unavailable",{message:contribErr(epochErr)}))+"</div>";
if(walletBox)walletBox.innerHTML=wallet?renderWalletCycleHtml(wallet,epochs):"<div class=\"empty\">"+esc(T("oc_wallet_cycle_unavailable",{message:contribErr(walletErr)}))+"</div>";
}
/* Wallet-to-wallet testnet coin transfers (GET /api/wallet,
   GET /api/wallet/transfers, POST /api/wallet/transfer,
   POST /api/wallet/transfers/import): available atoms are the
   node's derived accrued+received-sent figure, shown with the
   server's testnet/not-paid labels verbatim. An unreachable node
   shows no balance at all, and a receipt row is never rendered as
   paid or spendable. */
function renderTransfersHtml(d){
const transfers=Array.isArray(d.transfers)?d.transfers:[];
let html="<div class=\"kv-grid\">"+
"<span>"+T("oc_contrib_network")+"</span><b>"+esc(d.network??T("oc_contrib_unknown"))+"</b>"+
"<span>"+T("oc_contrib_payout_status")+"</span><b>"+esc(d.payout_status??T("oc_contrib_unknown"))+"</b>"+
"<span>"+T("oc_contrib_spendable")+"</span><b>"+(d.is_spendable_balance===false?T("oc_contrib_not_spendable"):T("oc_contrib_unknown"))+"</b>"+
"<span>"+T("oc_transfer_wallet_id")+"</span><b style=\"word-break:break-all\">"+esc(d.wallet_id??T("oc_contrib_unknown"))+"</b>"+
"<span>"+T("oc_transfer_accrued")+"</span><b>"+contribAtoms(d.accrued_testnet_atoms)+"</b>"+
"<span>"+T("oc_transfer_received")+"</span><b>"+contribAtoms(d.received_testnet_atoms)+"</b>"+
"<span>"+T("oc_transfer_received_verified")+"</span><b>"+contribAtoms(d.received_network_verified_testnet_atoms)+"</b>"+
"<span>"+T("oc_transfer_received_unverified")+"</span><b>"+contribAtoms(d.received_unverified_testnet_atoms)+"</b>"+
"<span>"+T("oc_transfer_sent")+"</span><b>"+contribAtoms(d.sent_testnet_atoms)+"</b>"+
"<span>"+T("oc_transfer_available")+"</span><b>"+contribAtoms(d.available_testnet_atoms)+"</b></div>";
html+="<h3>"+T("oc_transfer_history")+"</h3>";
html+=transfers.length?transfers.slice().reverse().map(r=>"<div class=\"task-card\"><div class=\"task-meta\"><span>"+(r.direction==="received"?T("oc_transfer_direction_received"):T("oc_transfer_direction_sent"))+"</span><span>"+contribAtoms(r.amount_testnet_atoms)+"</span><span style=\"word-break:break-all\">"+esc(String(r.direction==="received"?r.from_wallet:r.to_wallet).slice(0,16))+"…</span><span>"+esc(r.network??T("oc_contrib_unknown"))+"</span><span>"+esc(r.payout_status??T("oc_contrib_unknown"))+"</span><span>"+(r.network_verified===true?T("oc_transfer_trust_attested"):T("oc_transfer_trust_unverified"))+"</span><span>"+(r.memo?esc(r.memo):"")+"</span><span>"+(r.issued_at_unix==null?T("oc_contrib_unknown"):esc(new Date(Number(r.issued_at_unix)*1000).toLocaleString()))+"</span></div></div>").join("")
:"<div class=\"empty\">"+T("oc_transfer_empty")+"</div>";
return html;
}
/* Standalone receipt verification (POST /api/wallet/transfers/verify):
   checks signature, labels and expiry WITHOUT crediting anything.
   valid=true only means the named sender signed these testnet terms;
   the server's not-paid/not-spendable labels and meaning text are
   shown verbatim (escaped), and a shapeless reply renders as
   unavailable rather than as a verdict. */
function renderTransferVerifyHtml(d){
if(!d||typeof d!=="object"||typeof d.valid!=="boolean")return "<div class=\"empty\">"+esc(T("oc_transfer_verify_unavailable"))+"</div>";
const labels="<div class=\"kv-grid\">"+
"<span>"+T("oc_contrib_network")+"</span><b>"+esc(d.network??T("oc_contrib_unknown"))+"</b>"+
"<span>"+T("oc_contrib_payout_status")+"</span><b>"+esc(d.payout_status??T("oc_contrib_unknown"))+"</b>"+
"<span>"+T("oc_contrib_spendable")+"</span><b>"+(d.is_spendable_balance===false?T("oc_contrib_not_spendable"):T("oc_contrib_unknown"))+"</b></div>";
if(d.valid!==true)return "<div class=\"notice\">"+esc(T("oc_transfer_verify_invalid",{message:String(d.error??T("oc_contrib_unknown"))}))+"</div>"+labels;
return "<div class=\"notice\">"+esc(T("oc_transfer_verify_valid"))+"</div><div class=\"kv-grid\">"+
"<span>"+T("oc_transfer_verify_id")+"</span><b style=\"word-break:break-all\">"+esc(d.transfer_id??T("oc_contrib_unknown"))+"</b>"+
"<span>"+T("oc_transfer_verify_from")+"</span><b style=\"word-break:break-all\">"+esc(d.from_wallet??T("oc_contrib_unknown"))+"</b>"+
"<span>"+T("oc_transfer_verify_to")+"</span><b style=\"word-break:break-all\">"+esc(d.to_wallet??T("oc_contrib_unknown"))+"</b>"+
"<span>"+T("oc_transfer_verify_amount")+"</span><b>"+contribAtoms(d.amount_testnet_atoms)+"</b></div>"+labels+
(d.meaning?"<div class=\"notice\">"+esc(d.meaning)+"</div>":"");
}
async function loadTransfers(keepState){
const body=document.getElementById("ocTransferBody"),s=document.getElementById("ocTransferState");
if(!body||!s)return;
try{const d=await get("/api/wallet/transfers");body.innerHTML=renderTransfersHtml(d);if(!keepState)s.textContent=T("oc_transfer_notice")}
catch(e){body.innerHTML="";s.textContent=T("oc_transfer_unavailable",{message:contribErr(e)})}
}
function showReceiveQr(){
get("/api/onebank/wallet").then(d=>{
const id=d.awe_id||"";
if(!id){return}
const qr=qrcode(0,"M");qr.addData(id);qr.make();
const box=document.createElement("div");box.className="qr-modal";
box.innerHTML="<div class=\"qr-dialog\"><h3>"+T("oc_receive_title")+"</h3><div class=\"qr-box\">"+qr.createSvgTag({cellSize:4,margin:2,scalable:true})+"</div><p class=\"muted\" style=\"word-break:break-all\">"+esc(id)+"</p><p class=\"muted\">"+T("oc_receive_hint")+"</p><button class=\"primary\" id=\"qrClose\">"+T("oc_close")+"</button></div>";
document.body.appendChild(box);
box.querySelector("#qrClose").onclick=()=>box.remove();
}).catch(()=>{const s=document.getElementById("ocWalletState");if(s)s.textContent=T("oc_wallet_unavailable");});
}
async function scanToPay(){
const s=document.getElementById('ocWalletState');if(!s)return;
if(!('BarcodeDetector' in window)||!navigator.mediaDevices||!navigator.mediaDevices.getUserMedia){s.textContent=T("oc_scan_unsupported");return}
let detector;try{detector=new BarcodeDetector({formats:['qr_code']})}catch(e){s.textContent=T("oc_scan_unsupported");return}
let stream=null,stopped=false;
const box=document.createElement('div');box.className='qr-modal';
box.innerHTML='<div class="qr-dialog"><h3>'+T("oc_scan_title")+'</h3><video autoplay playsinline style="width:100%;max-width:320px;border-radius:8px;background:#000"></video><p class="muted">'+T("oc_scan_hint")+'</p><button class="primary" id="qrScanClose">'+T("oc_cancel")+'</button></div>';
document.body.appendChild(box);
const video=box.querySelector('video');
const close=()=>{stopped=true;if(stream)stream.getTracks().forEach(t=>t.stop());box.remove()};
box.querySelector('#qrScanClose').onclick=close;
const finish=id=>{const input=document.getElementById('ocRecipient');if(input)input.value=id;close();s.textContent=T("oc_scan_filled")};
try{
stream=await navigator.mediaDevices.getUserMedia({video:{facingMode:'environment'}});
video.srcObject=stream;
const deadline=Date.now()+30000;
while(!stopped&&Date.now()<deadline){
const codes=await detector.detect(video);
for(const code of codes){
const text=String(code.rawValue||'').trim();
if(/^[0-9a-fA-F]{64}$/.test(text)){finish(text.toLowerCase());return}
}
await new Promise(r=>setTimeout(r,400));
}
if(!stopped){s.textContent=T("oc_scan_timeout");close()}
}catch(e){s.textContent=T("oc_scan_fail",{message:e.message});close()}
}

async function loadOffers(){try{const remote=await get("/api/onebank/exchange/offers");if(Array.isArray(remote)){offers=remote;localStorage.setItem("awenet.onecoin.offers",JSON.stringify(remote));renderOffers()}}catch(_){}}
function renderOffers(){const b=document.getElementById("ocOffers");if(!b)return;b.innerHTML=offers.length?offers.map(o=>"<div class=\"offer-row\"><b>"+esc(o.side.toUpperCase())+"</b><span>"+esc(o.amount)+" ONECOIN</span><span>"+esc(o.price)+" "+esc(o.currency)+"/coin</span><span>"+esc(o.rail)+"</span><small>"+T("oc_local_draft")+"</small></div>").join(""):"<div class=\"empty\">"+T("oc_no_offers")+"</div>"}
document.querySelectorAll(".nav").forEach(n=>n.addEventListener("click",()=>{if(n.dataset.view==="onecoin"){document.querySelectorAll(".nav").forEach(x=>x.classList.toggle("active",x===n));document.getElementById("pageTitle").textContent=T("oc_page_title");window.AWEI18N.ready().then(render)}}));
})();
