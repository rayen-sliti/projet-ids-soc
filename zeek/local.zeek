##! =============================================================================
##! Zeek - configuration locale TP1 NIDS
##! Réseau surveillé : 192.168.10.0/24 - interface de capture : eth0 (sans IP)
##! Sonde NIDS : eth1 = 192.168.20.11 (réseau de gestion SOC)
##!
##! Installation :
##!   sudo cp zeek/local.zeek /opt/zeek/share/zeek/site/local.zeek
##!   (ou /usr/share/zeek/site/local.zeek selon le paquet)
##! L'interface eth0 se règle dans node.cfg :
##!   [zeek]
##!   type=standalone
##!   host=localhost
##!   interface=eth0
##! Puis : sudo zeekctl check && sudo zeekctl deploy
##!
##! Les alertes de détection sont écrites dans notice.log.
##! =============================================================================

# -----------------------------------------------------------------------------
# 1. Réseau local et format des logs
# -----------------------------------------------------------------------------
redef Site::local_nets += { 192.168.10.0/24 };

@load misc/loaded-scripts
@load misc/stats

# -----------------------------------------------------------------------------
# 2. Inventaire du réseau (hôtes, services, logiciels)
# -----------------------------------------------------------------------------
@load protocols/conn/known-hosts
@load protocols/conn/known-services
@load protocols/ssl/known-certs
@load frameworks/software/vulnerable
@load frameworks/software/version-changes
@load protocols/ftp/software
@load protocols/smtp/software
@load protocols/ssh/software
@load protocols/http/software

# -----------------------------------------------------------------------------
# 3. Scripts de détection fournis par Zeek
# -----------------------------------------------------------------------------
# Traceroute
@load misc/detect-traceroute

# Brute force SSH (SSH::Password_Guessing) - seuil abaissé pour le TP
@load protocols/ssh/detect-bruteforcing
redef SSH::password_guesses_limit = 5;
redef SSH::guessing_timeout = 5 mins;

# Injections SQL HTTP (HTTP::SQL_Injection_Attacker / _Victim) - seuil abaissé
# (script renommé detect-sql-injection à partir de Zeek 8.0)
@if ( Version::at_least("8.0") )
@load protocols/http/detect-sql-injection
@else
@load protocols/http/detect-sqli
@endif
redef HTTP::sqli_requests_threshold = 5.0;

# FTP : commandes SITE EXEC suspectes
@load protocols/ftp/detect

# DNS : noms internes résolus vers des adresses externes
@load protocols/dns/detect-external-names

# SSL/TLS : certificats invalides, chiffrements faibles
@load protocols/ssl/validate-certs
@load protocols/ssl/log-hostcerts-only
@load protocols/ssl/weak-keys

# Hachage des fichiers transférés
@load frameworks/files/hash-all-files

# -----------------------------------------------------------------------------
# 4. Détections personnalisées du TP1
# -----------------------------------------------------------------------------
@load base/frameworks/sumstats
@load base/frameworks/notice

module TP1;

export {
	redef enum Notice::Type += {
		## Plus de 15 connexions TCP échouées (S0 ou REJ) en 30 s depuis une
		## même source : balayage de ports (exigence de l'énoncé, 4.2 B)
		Port_Scan,
		## Une source a envoyé des pings à de nombreux hôtes
		Ping_Sweep,
		## Connexion Telnet (protocole en clair)
		Telnet_Usage,
		## User-Agent d'un outil d'attaque connu
		Attack_Tool_User_Agent,
		## Directory traversal, XSS, injection de commande dans une URI
		Web_Attack,
		## Login FTP anonyme
		FTP_Anonymous_Login,
		## Requête DNS vers un domaine .onion
		DNS_Onion_Query,
	};

	## Alerte quand une source dépasse ce nombre de connexions échouées...
	const failed_conn_limit = 15 &redef;
	## ... sur cette fenêtre
	const failed_conn_window = 30 secs &redef;

	## Nombre d'hôtes distincts pingés avant l'alerte de ping sweep
	const sweep_host_threshold = 10.0 &redef;
	## Fenêtre d'observation des ping sweeps
	const sweep_interval = 5 mins &redef;

	## Outils d'attaque reconnus par leur User-Agent
	const attack_tool_agents = /nikto|sqlmap|nmap|gobuster|dirbuster|wpscan|hydra|masscan|zgrab/i &redef;
	## Motifs d'attaques web dans l'URI
	const web_attack_uri = /\.\.\/|\/etc\/passwd|<script|(;|\||\$\()[[:space:]]*(id|whoami|uname|cat|ls|wget|curl|nc)/i &redef;
}

# --- Ping sweep (SumStats) ----------------------------------------------------
event zeek_init()
	{
	local r_sweep = SumStats::Reducer($stream="tp1.sweep", $apply=set(SumStats::UNIQUE));
	SumStats::create([$name="tp1-ping-sweep",
	                  $epoch=sweep_interval,
	                  $reducers=set(r_sweep),
	                  $threshold_val(key: SumStats::Key, result: SumStats::Result) =
	                  	{
	                  	return result["tp1.sweep"]$unique + 0.0;
	                  	},
	                  $threshold=sweep_host_threshold,
	                  $threshold_crossed(key: SumStats::Key, result: SumStats::Result) =
	                  	{
	                  	NOTICE([$note=Ping_Sweep,
	                  	        $src=key$host,
	                  	        $msg=fmt("%s a pingé au moins %d hôtes distincts en %s",
	                  	                 key$host, result["tp1.sweep"]$unique, sweep_interval),
	                  	        $identifier=cat(key$host)]);
	                  	}]);
	}

# --- Connexions échouées : balayage de ports ---------------------------------
# Chaque tentative TCP vers le réseau surveillé qui échoue est horodatée pour
# sa source, au moment même de l'échec (et non à l'écriture de conn.log) :
#   connection_rejected : SYN suivi d'un RST      -> état REJ dans conn.log
#   connection_attempt  : SYN resté sans réponse  -> état S0 dans conn.log
# Fenêtre glissante : dès que plus de 15 échecs tiennent dans les 30 dernières
# secondes, une notice TP1::Port_Scan est émise (une par source et par heure,
# grâce à $identifier et à la suppression par défaut du framework Notice).
global failed_times: table[addr] of vector of time &read_expire = 5 mins;

function count_failed_connection(c: connection)
	{
	if ( c$id$resp_h !in Site::local_nets )
		return;

	local src = c$id$orig_h;
	local now = network_time();
	local recent: vector of time = vector();

	if ( src in failed_times )
		for ( i in failed_times[src] )
			if ( now - failed_times[src][i] <= failed_conn_window )
				recent += failed_times[src][i];

	recent += now;
	failed_times[src] = recent;

	if ( |recent| > failed_conn_limit )
		NOTICE([$note=Port_Scan,
		        $src=src,
		        $msg=fmt("%s : plus de %d connexions échouées (S0/REJ) en %s - balayage de ports probable",
		                 src, failed_conn_limit, failed_conn_window),
		        $sub=fmt("%d connexions échouées dans la fenêtre", |recent|),
		        $identifier=cat(src)]);
	}

event connection_rejected(c: connection)
	{
	count_failed_connection(c);
	}

event connection_attempt(c: connection)
	{
	count_failed_connection(c);
	}

event icmp_echo_request(c: connection, info: icmp_info, id: count, seq: count, payload: string)
	{
	if ( c$id$resp_h !in Site::local_nets )
		return;

	SumStats::observe("tp1.sweep", [$host=c$id$orig_h], [$str=cat(c$id$resp_h)]);
	}

# --- Telnet ------------------------------------------------------------------
event connection_established(c: connection)
	{
	if ( c$id$resp_p == 23/tcp && c$id$resp_h in Site::local_nets )
		NOTICE([$note=Telnet_Usage,
		        $conn=c,
		        $msg=fmt("Connexion Telnet de %s vers %s", c$id$orig_h, c$id$resp_h),
		        $identifier=cat(c$id$orig_h, c$id$resp_h)]);
	}

# --- HTTP : outils d'attaque et attaques web ---------------------------------
event HTTP::log_http(rec: HTTP::Info)
	{
	if ( rec$id$resp_h !in Site::local_nets )
		return;

	if ( rec?$user_agent && attack_tool_agents in rec$user_agent )
		NOTICE([$note=Attack_Tool_User_Agent,
		        $id=rec$id,
		        $src=rec$id$orig_h,
		        $msg=fmt("Outil d'attaque détecté depuis %s", rec$id$orig_h),
		        $sub=rec$user_agent,
		        $identifier=cat(rec$id$orig_h, rec$user_agent)]);

	if ( rec?$uri && web_attack_uri in unescape_URI(rec$uri) )
		NOTICE([$note=Web_Attack,
		        $id=rec$id,
		        $src=rec$id$orig_h,
		        $msg=fmt("URI malveillante de %s vers %s", rec$id$orig_h, rec$id$resp_h),
		        $sub=rec$uri,
		        $identifier=cat(rec$id$orig_h, rec$uri)]);
	}

# --- FTP anonyme -------------------------------------------------------------
event ftp_request(c: connection, command: string, arg: string)
	{
	if ( command == "USER" && to_lower(arg) in set("anonymous", "ftp") )
		NOTICE([$note=FTP_Anonymous_Login,
		        $conn=c,
		        $msg=fmt("Login FTP anonyme de %s vers %s", c$id$orig_h, c$id$resp_h),
		        $identifier=cat(c$id$orig_h, c$id$resp_h)]);
	}

# --- DNS .onion --------------------------------------------------------------
event DNS::log_dns(rec: DNS::Info)
	{
	if ( rec?$query && /\.onion$/i in rec$query )
		NOTICE([$note=DNS_Onion_Query,
		        $id=rec$id,
		        $src=rec$id$orig_h,
		        $msg=fmt("Requête DNS .onion depuis %s", rec$id$orig_h),
		        $sub=rec$query,
		        $identifier=cat(rec$id$orig_h, rec$query)]);
	}

# -----------------------------------------------------------------------------
# 5. Journaux au format JSON (directive placée en fin de fichier, énoncé 4.2 B)
# -----------------------------------------------------------------------------
@load policy/tuning/json-logs.zeek
