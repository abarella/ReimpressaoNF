<?php
/**
 * Consulta NF Internet por data de emissão (dEmi) e grupo de emissor
 */

require_once __DIR__ . DIRECTORY_SEPARATOR . 'siem_middleware.php';

mb_internal_encoding('UTF-8');
mb_http_output('UTF-8');

if (!headers_sent()) {
    header('Content-Type: text/html; charset=UTF-8');
}

require_once __DIR__ . DIRECTORY_SEPARATOR . 'config.php';
require_once __DIR__ . DIRECTORY_SEPARATOR . 'auth.php';

function utf8_consulta($str) {
    if ($str === null || $str === '') {
        return $str;
    }
    if (!is_string($str)) {
        return $str;
    }
    if (!mb_check_encoding($str, 'UTF-8')) {
        return mb_convert_encoding($str, 'UTF-8', 'ISO-8859-1');
    }
    return $str;
}

/**
 * Conecta ao banco (mesma lógica de reimpressaoNF.php)
 */
function conectarBancoConsulta() {
    $options = [
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC
    ];

    $server = DB_SERVER;
    $port = null;

    if (strpos($server, ',') !== false) {
        $parts = explode(',', $server, 2);
        $server = trim($parts[0]);
        $port = trim($parts[1]);
    }

    if (!$port && strpos($server, ':') !== false) {
        $parts = explode(':', $server, 2);
        $server = trim($parts[0]);
        $port = trim($parts[1]);
    }

    if (!$port) {
        $port = '1433';
    }

    $serverWithPort = $server . ',' . $port;

    $configs = [
        "sqlsrv:Server={$serverWithPort};Database=" . DB_DATABASE . ";LoginTimeout=5",
        "sqlsrv:Server=" . DB_SERVER . ";Database=" . DB_DATABASE . ";LoginTimeout=5",
        "sqlsrv:Server={$serverWithPort};Database=" . DB_DATABASE . ";Encrypt=no;LoginTimeout=5",
        "sqlsrv:Server={$server};Database=" . DB_DATABASE . ";LoginTimeout=5",
        "sqlsrv:Server={$serverWithPort};Database=" . DB_DATABASE . ";TrustServerCertificate=yes;Encrypt=no;LoginTimeout=5",
        "sqlsrv:Server=" . DB_SERVER . ";Database=" . DB_DATABASE . ";TrustServerCertificate=yes;Encrypt=no;LoginTimeout=5",
        "sqlsrv:Server={$serverWithPort};Database=" . DB_DATABASE . ";TrustServerCertificate=yes;LoginTimeout=5",
    ];

    foreach ($configs as $dsn) {
        try {
            $pdo = new PDO($dsn, DB_USER, DB_PASSWORD, $options);
            $stmt = $pdo->query("SELECT 1");
            if ($stmt) {
                return $pdo;
            }
        } catch (PDOException $e) {
            continue;
        }
    }

    throw new Exception('Erro ao conectar ao banco de dados.');
}

requerAutenticacao();

// Mesma lista de impressoras que reimpressaoNF.php
$IMPRESSORAS = [
    'PDF' => '\\\\10.0.22.51\\pdf_entrada',
    'Impressora CTER' => '\\\\10.0.22.51\\CTR',
    'Impressora ENTRADA' => '\\\\10.0.22.51\\ENTRADA',
    'Impressora IMPORTAÇÃO' => '\\\\10.0.22.51\\IMPORTACAO',
    'Impressora ALMOXARIFADO' => '\\\\10.0.22.51\\PEDRO',
];

/** Grupo de emissor (chave GET) => valores em minúsculas para a.emissor no banco (ordem do combo) */
$EMISSOR_POR_GRUPO = [
    'alm' => ['alm'],
    'cr1_cr2' => ['cr1', 'cr2'],
    'ctr' => ['ctr'],
    'imp' => ['imp'],
];

$EMISSOR_LABELS = [
    'alm' => 'ALM',
    'cr1_cr2' => 'CR1 e CR2',
    'ctr' => 'CTR',
    'imp' => 'IMP',
];

$hoje = new DateTimeImmutable('today');
$dataParam = isset($_GET['data']) ? trim((string) $_GET['data']) : '';
$avisoDataInvalida = false;

if ($dataParam !== '') {
    $parsed = DateTimeImmutable::createFromFormat('Y-m-d', $dataParam);
    if ($parsed instanceof DateTimeImmutable && $parsed->format('Y-m-d') === $dataParam) {
        $dia = (int) $parsed->format('j');
        $mes = (int) $parsed->format('n');
        $ano = (int) $parsed->format('Y');
        $dataInputValue = $dataParam;
    } else {
        $avisoDataInvalida = true;
        $dia = (int) $hoje->format('j');
        $mes = (int) $hoje->format('n');
        $ano = (int) $hoje->format('Y');
        $dataInputValue = $hoje->format('Y-m-d');
    }
} else {
    $dia = (int) $hoje->format('j');
    $mes = (int) $hoje->format('n');
    $ano = (int) $hoje->format('Y');
    $dataInputValue = $hoje->format('Y-m-d');
}

$emissorParamRaw = isset($_GET['emissor']) ? trim((string) $_GET['emissor']) : '';
$avisoEmissorInvalido = false;
if ($emissorParamRaw !== '' && !array_key_exists($emissorParamRaw, $EMISSOR_POR_GRUPO)) {
    $avisoEmissorInvalido = true;
    $emissorGrupoChave = 'cr1_cr2';
} elseif (array_key_exists($emissorParamRaw, $EMISSOR_POR_GRUPO)) {
    $emissorGrupoChave = $emissorParamRaw;
} else {
    $emissorGrupoChave = 'cr1_cr2';
}

$erro = null;
$linhas = [];

$emisoresSql = $EMISSOR_POR_GRUPO[$emissorGrupoChave];
$inPlaceholders = [];
$paramsConsulta = [
    ':ano' => $ano,
    ':mes' => $mes,
    ':dia' => $dia,
];
foreach ($emisoresSql as $i => $emVal) {
    $ph = ':em_' . $i;
    $inPlaceholders[] = $ph;
    $paramsConsulta[$ph] = $emVal;
}
$inSql = implode(', ', $inPlaceholders);

$sql = <<<SQL
SELECT
    a.nNF,
    c.No_Nota,
    a.emissor,
    a.tentativas,
    a.enderDest_UF,
    CASE WHEN b.p110prod <> 'EMB.GER.' THEN b.p110chve ELSE b.p110lotekt END AS Lote,
    b.p110serie,
    b.p110atv,
    a.notafis_oid,
    a.dEmi,
    a.hSaiEnt,
    b.p110trn2,
    a.dest_xNome,
    d.p257_viatrans,
    b.p110ccli,
    c.Tot_prod
FROM vendasInternet..TNFe_IDENTIFICACAO a
INNER JOIN ipenfat..notafis c ON a.notafis_oid = c.notafis_oid
LEFT JOIN vendasPelicano..TCACP110 b ON b.p110fisc = c.No_Nota
LEFT JOIN vendasPelicano..T0257_TRANSPORTE2 d ON d.p257_viatransid = b.p257_viatransid
WHERE 1 = 1
  AND a.protocolo_autorizacao IS NOT NULL
  AND YEAR(a.dEmi) = :ano
  AND MONTH(a.dEmi) = :mes
  AND DAY(a.dEmi) = :dia
  AND a.emissor IN ($inSql)
ORDER BY a.nNF DESC
SQL;

try {
    $pdo = conectarBancoConsulta();
    $stmt = $pdo->prepare($sql);
    $stmt->execute($paramsConsulta);
    $linhas = $stmt->fetchAll();
} catch (Throwable $e) {
    error_log('consulta_nf_cr_hoje: ' . $e->getMessage());
    $erro = 'Não foi possível carregar os dados. Tente novamente ou contate o suporte.';
}

$listaNoNotas = [];
if (!$erro && !empty($linhas)) {
    foreach ($linhas as $r) {
        $nn = $r['No_Nota'] ?? $r['no_nota'] ?? '';
        $s = $nn !== null && $nn !== '' ? (string) $nn : '';
        if ($s !== '' && !in_array($s, $listaNoNotas, true)) {
            $listaNoNotas[] = $s;
        }
    }
}

$tituloData = sprintf('%02d/%02d/%04d', $dia, $mes, $ano);
$tituloEmissor = $EMISSOR_LABELS[$emissorGrupoChave] ?? $emissorGrupoChave;
?>
<!DOCTYPE html>
<html lang="pt-BR">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>NF Internet — <?php echo htmlspecialchars($tituloEmissor, ENT_QUOTES, 'UTF-8'); ?> — <?php echo htmlspecialchars($tituloData, ENT_QUOTES, 'UTF-8'); ?></title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body {
            font-family: Arial, sans-serif;
            background-color: #e5e3f4;
            padding: 0;
            margin: 0;
        }
        .main-header {
            background: linear-gradient(to bottom, #4a90e2, #357abd);
            padding: 0.5rem 1rem;
            display: flex;
            align-items: center;
            justify-content: space-between;
            box-shadow: 0 0.125rem 0.25rem rgba(0,0,0,0.075);
            position: relative;
        }
        .main-header::after {
            content: '';
            position: absolute;
            bottom: 0;
            left: 0;
            right: 0;
            height: 3px;
            background-color: #ff6b35;
        }
        .applicationname-light {
            font-size: 1.15rem;
            font-weight: 600;
            color: white;
            text-shadow: 0 1px 2px rgba(0,0,0,0.2);
        }
        .nav-actions {
            display: flex;
            align-items: center;
            gap: 10px;
        }
        .nav-actions a {
            color: white;
            text-decoration: none;
            padding: 8px 14px;
            background-color: rgba(255,255,255,0.2);
            border-radius: 5px;
            font-size: 0.9rem;
            font-weight: bold;
        }
        .nav-actions a:hover { background-color: rgba(255,255,255,0.35); }
        .container {
            max-width: 100%;
            margin: 24px auto;
            padding: 0 16px 32px;
        }
        .panel {
            background: #fff;
            border-radius: 10px;
            padding: 20px;
            box-shadow: 0 2px 10px rgba(0,0,0,0.1);
        }
        h1 {
            color: #180a7b;
            font-size: 1.25rem;
            margin-bottom: 8px;
        }
        .sub {
            color: #555;
            margin-bottom: 16px;
            font-size: 0.95rem;
        }
        .erro {
            background: #f8d7da;
            color: #721c24;
            border: 1px solid #f5c6cb;
            padding: 12px 14px;
            border-radius: 5px;
            margin-bottom: 16px;
        }
        .table-wrap {
            overflow-x: auto;
            border: 1px solid #ddd;
            border-radius: 6px;
        }
        table {
            border-collapse: collapse;
            width: 100%;
            font-size: 12px;
        }
        th, td {
            border: 1px solid #e0e0e0;
            padding: 8px 6px;
            text-align: left;
            vertical-align: top;
            white-space: nowrap;
        }
        th {
            background: #180a7b;
            color: #fff;
            position: sticky;
            top: 0;
            z-index: 1;
        }
        tr:nth-child(even) { background: #f9f9f9; }
        td.wrap { white-space: normal; max-width: 220px; }
        .toolbar-impressao {
            display: flex;
            flex-wrap: wrap;
            align-items: flex-end;
            gap: 16px 24px;
            margin-bottom: 16px;
            padding: 14px;
            background: #f9f9f9;
            border-radius: 8px;
            border: 1px solid #e8e8e8;
        }
        .toolbar-impressao .campo {
            display: flex;
            flex-direction: column;
            gap: 6px;
        }
        .toolbar-impressao label {
            font-weight: bold;
            color: #333;
            font-size: 13px;
        }
        .toolbar-impressao select {
            min-width: 260px;
            padding: 10px;
            border: 1px solid #ddd;
            border-radius: 5px;
            font-size: 14px;
        }
        .fixos {
            font-size: 13px;
            color: #444;
            line-height: 1.5;
        }
        .fixos strong { color: #180a7b; }
        .btn-reimprimir {
            padding: 6px 12px;
            font-size: 12px;
            font-weight: bold;
            border: none;
            border-radius: 5px;
            cursor: pointer;
            background-color: #180a7b;
            color: #fff;
        }
        .btn-reimprimir:hover:not(:disabled) { background-color: #2a1ba8; }
        .btn-reimprimir:disabled { opacity: 0.6; cursor: not-allowed; }
        .msg-linha {
            font-size: 11px;
            margin-top: 4px;
            max-width: 140px;
            white-space: normal;
        }
        .msg-linha:empty {
            display: none;
            margin-top: 0;
        }
        .msg-linha.err { color: #721c24; }
        #alertConsulta {
            display: none;
            padding: 12px 14px;
            border-radius: 5px;
            margin-bottom: 14px;
            font-size: 14px;
        }
        #alertConsulta.show { display: block; }
        #alertConsulta.ok {
            background: #d4edda;
            color: #155724;
            border: 1px solid #c3e6cb;
        }
        #alertConsulta.err {
            background: #f8d7da;
            color: #721c24;
            border: 1px solid #f5c6cb;
        }
        #alertConsulta.info {
            background: #e3f2fd;
            color: #0d47a1;
            border: 1px solid #90caf9;
        }
        .toolbar-acoes {
            display: flex;
            flex-wrap: wrap;
            align-items: center;
            gap: 10px;
        }
        .btn-reimprimir-todas {
            padding: 10px 18px;
            font-size: 14px;
            font-weight: bold;
            border: none;
            border-radius: 5px;
            cursor: pointer;
            background-color: #e65100;
            color: #fff;
        }
        .btn-reimprimir-todas:hover:not(:disabled) { background-color: #bf360c; }
        .btn-reimprimir-todas:disabled { opacity: 0.55; cursor: not-allowed; }
        .form-data-filtro {
            display: flex;
            flex-wrap: wrap;
            align-items: flex-end;
            gap: 12px 16px;
            margin-bottom: 16px;
            padding: 14px;
            background: #f0f4fc;
            border-radius: 8px;
            border: 1px solid #d0d8ec;
        }
        .form-data-filtro .campo-data {
            display: flex;
            flex-direction: column;
            gap: 6px;
        }
        .form-data-filtro label {
            font-weight: bold;
            color: #333;
            font-size: 13px;
        }
        .form-data-filtro input[type="date"],
        .form-data-filtro select {
            padding: 10px 12px;
            border: 1px solid #ddd;
            border-radius: 5px;
            font-size: 14px;
            font-family: Arial, sans-serif;
            min-height: 42px;
            box-sizing: border-box;
        }
        .form-data-filtro select {
            min-width: 200px;
        }
        .btn-atualizar {
            padding: 10px 20px;
            font-size: 14px;
            font-weight: bold;
            border: none;
            border-radius: 5px;
            cursor: pointer;
            background-color: #357abd;
            color: #fff;
            min-height: 42px;
            box-sizing: border-box;
            align-self: flex-end;
        }
        .btn-atualizar:hover { background-color: #2a6199; }
        .aviso-data {
            color: #856404;
            background: #fff3cd;
            border: 1px solid #ffeeba;
            padding: 10px 12px;
            border-radius: 5px;
            margin-bottom: 14px;
            font-size: 14px;
        }
    </style>
</head>
<body>
    <nav class="main-header">
        <div class="applicationname-light">NF Internet — por data e emissor</div>
        <div class="nav-actions">
            <a href="reimpressaoNF.php">Voltar à reimpressão</a>
            <?php
            $usuario = obterUsuario();
            if ($usuario):
            ?>
                <span style="color:#fff;font-size:0.85rem;"><?php echo htmlspecialchars($usuario['displayName'] ?? $usuario['username'], ENT_QUOTES, 'UTF-8'); ?></span>
                <a href="reimpressaoNF.php?logout=1">Sair</a>
            <?php endif; ?>
        </div>
    </nav>

    <div class="container">
        <div class="panel">
            <h1>Notas autorizadas — <?php echo htmlspecialchars($tituloEmissor, ENT_QUOTES, 'UTF-8'); ?> — <?php echo htmlspecialchars($tituloData, ENT_QUOTES, 'UTF-8'); ?></h1>

            <form method="get" class="form-data-filtro" action="">
                <div class="campo-data">
                    <label for="data">Data de emissão (dEmi)</label>
                    <input type="date" name="data" id="data" value="<?php echo htmlspecialchars($dataInputValue, ENT_QUOTES, 'UTF-8'); ?>" required>
                </div>
                <div class="campo-data">
                    <label for="emissor">Emissor</label>
                    <select name="emissor" id="emissor" required>
                        <?php foreach ($EMISSOR_LABELS as $chave => $rotulo): ?>
                            <option value="<?php echo htmlspecialchars($chave, ENT_QUOTES, 'UTF-8'); ?>" <?php echo $chave === $emissorGrupoChave ? 'selected' : ''; ?>>
                                <?php echo htmlspecialchars($rotulo, ENT_QUOTES, 'UTF-8'); ?>
                            </option>
                        <?php endforeach; ?>
                    </select>
                </div>
                <button type="submit" class="btn-atualizar">Atualizar lista</button>
            </form>

            <?php if ($avisoDataInvalida): ?>
                <p class="aviso-data">A data informada não é válida. Foi usada a data de hoje na consulta.</p>
            <?php endif; ?>
            <?php if ($avisoEmissorInvalido): ?>
                <p class="aviso-data">O emissor informado na URL não é válido. Foi usado o grupo &quot;CR1 e CR2&quot; na consulta.</p>
            <?php endif; ?>

            <p class="sub">Consulta à base vendas Internet, filtrando pela data de emissão (dEmi) e pelo grupo de emissor selecionado no campo emissor da identificação da NF.</p>

            <?php if ($erro): ?>
                <div class="erro"><?php echo htmlspecialchars($erro, ENT_QUOTES, 'UTF-8'); ?></div>
            <?php else: ?>
                <p style="margin-bottom:12px;color:#333;"><strong><?php echo (int) count($linhas); ?></strong> registro(s) para esta data e emissor.</p>
            <?php endif; ?>

            <?php if ($erro): ?>
            <?php elseif (count($linhas) === 0): ?>
                <p>Nenhum registro encontrado para a data e o emissor selecionados.</p>
            <?php else: ?>

                <div id="alertConsulta" role="status"></div>

                <div class="toolbar-impressao">
                    <div class="campo">
                        <label for="impressora">Selecione a impressora</label>
                        <select id="impressora" name="impressora" required>
                            <?php foreach ($IMPRESSORAS as $nome => $caminho): ?>
                                <option value="<?php echo htmlspecialchars($nome, ENT_QUOTES, 'UTF-8'); ?>" <?php echo $nome === 'PDF' ? 'selected' : ''; ?>>
                                    <?php echo htmlspecialchars($nome, ENT_QUOTES, 'UTF-8'); ?>
                                </option>
                            <?php endforeach; ?>
                        </select>
                    </div>
                    <div class="fixos">
                        <div><strong>Opção de busca:</strong> Nota Fiscal (fixo nesta tela)</div>
                        <div><strong>Tipo de impressão:</strong> Jogo completo (fixo)</div>
                    </div>
                    <div class="toolbar-acoes">
                        <button type="button" id="btnReimprimirTodas" class="btn-reimprimir-todas" <?php echo count($listaNoNotas) === 0 ? 'disabled' : ''; ?>>
                            Reimprimir todas (<?php echo (int) count($listaNoNotas); ?> notas)
                        </button>
                    </div>
                </div>

                <input type="hidden" id="csrf_token" value="<?php echo htmlspecialchars(gerarTokenCSRF(), ENT_QUOTES, 'UTF-8'); ?>">
                <script type="application/json" id="lista-no-notas-json"><?php echo json_encode($listaNoNotas, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_UNESCAPED_UNICODE); ?></script>

                <div class="table-wrap">
                    <table>
                        <thead>
                            <tr>
                                <th>Reimprimir</th>
                                <th>nNF</th>
                                <th>Emissor</th>
                                <th>Tentativas</th>
                                <th>UF</th>
                                <th>Lote</th>
                                <th>Série</th>
                                <th>ATV</th>
                                <th>idNota</th>
                                <th>Emissão</th>
                                <th>Hora</th>
                                <th>Transp.</th>
                                <th>Razão Social</th>
                                <th>Via transp.</th>
                                <th>Cod. Cli</th>
                                <th>Tot. Prod.</th>
                            </tr>
                        </thead>
                        <tbody>
                            <?php foreach ($linhas as $r): ?>
                                <?php
                                $noNota = $r['No_Nota'] ?? $r['no_nota'] ?? '';
                                $noNotaStr = $noNota !== null && $noNota !== '' ? (string) $noNota : '';
                                ?>
                                <tr>
                                    <td>
                                        <?php if ($noNotaStr !== ''): ?>
                                            <button type="button" class="btn-reimprimir" data-no-nota="<?php echo htmlspecialchars($noNotaStr, ENT_QUOTES, 'UTF-8'); ?>">Reimprimir</button>
                                            <div class="msg-linha" aria-live="polite"></div>
                                        <?php else: ?>
                                            <span style="color:#999;">—</span>
                                        <?php endif; ?>
                                    </td>
                                    <td><?php echo htmlspecialchars((string)($r['nNF'] ?? ''), ENT_QUOTES, 'UTF-8'); ?></td>
                                    <td><?php echo htmlspecialchars(utf8_consulta($r['emissor'] ?? ''), ENT_QUOTES, 'UTF-8'); ?></td>
                                    <td><?php echo htmlspecialchars((string)($r['tentativas'] ?? ''), ENT_QUOTES, 'UTF-8'); ?></td>
                                    <td><?php echo htmlspecialchars(utf8_consulta($r['enderDest_UF'] ?? ''), ENT_QUOTES, 'UTF-8'); ?></td>
                                    <td><?php echo htmlspecialchars(utf8_consulta($r['Lote'] ?? ''), ENT_QUOTES, 'UTF-8'); ?></td>
                                    <td><?php echo htmlspecialchars(utf8_consulta($r['p110serie'] ?? ''), ENT_QUOTES, 'UTF-8'); ?></td>
                                    <td><?php echo htmlspecialchars(utf8_consulta($r['p110atv'] ?? ''), ENT_QUOTES, 'UTF-8'); ?></td>
                                    <td><?php echo htmlspecialchars((string)($r['notafis_oid'] ?? ''), ENT_QUOTES, 'UTF-8'); ?></td>
                                    <td><?php
                                        $demi = $r['dEmi'] ?? '';
                                        if ($demi instanceof DateTimeInterface) {
                                            echo htmlspecialchars($demi->format('d/m/Y'), ENT_QUOTES, 'UTF-8');
                                        } elseif ($demi !== null && $demi !== '') {
                                            $s = trim((string) $demi);
                                            try {
                                                $dt = new DateTimeImmutable($s);
                                                echo htmlspecialchars($dt->format('d/m/Y'), ENT_QUOTES, 'UTF-8');
                                            } catch (Throwable $e) {
                                                echo htmlspecialchars(utf8_consulta($s), ENT_QUOTES, 'UTF-8');
                                            }
                                        }
                                    ?></td>
                                    <td><?php echo htmlspecialchars(utf8_consulta($r['hSaiEnt'] ?? ''), ENT_QUOTES, 'UTF-8'); ?></td>
                                    <td><?php echo htmlspecialchars(utf8_consulta($r['p110trn2'] ?? ''), ENT_QUOTES, 'UTF-8'); ?></td>
                                    <td class="wrap"><?php echo htmlspecialchars(utf8_consulta($r['dest_xNome'] ?? ''), ENT_QUOTES, 'UTF-8'); ?></td>
                                    <td><?php echo htmlspecialchars(utf8_consulta($r['p257_viatrans'] ?? ''), ENT_QUOTES, 'UTF-8'); ?></td>
                                    <td><?php echo htmlspecialchars(utf8_consulta($r['p110ccli'] ?? ''), ENT_QUOTES, 'UTF-8'); ?></td>
                                    <td><?php echo htmlspecialchars((string)($r['Tot_prod'] ?? ''), ENT_QUOTES, 'UTF-8'); ?></td>
                                </tr>
                            <?php endforeach; ?>
                        </tbody>
                    </table>
                </div>
            <?php endif; ?>
        </div>
    </div>

    <?php if (!$erro && count($linhas) > 0): ?>
    <script>
        (function () {
            const impressoraEl = document.getElementById('impressora');
            const csrfEl = document.getElementById('csrf_token');
            const alertEl = document.getElementById('alertConsulta');
            const btnTodas = document.getElementById('btnReimprimirTodas');
            var listaNoNotasEl = document.getElementById('lista-no-notas-json');
            var listaNoNotas = [];
            try {
                listaNoNotas = listaNoNotasEl ? JSON.parse(listaNoNotasEl.textContent) : [];
            } catch (e) {
                listaNoNotas = [];
            }

            function mostrarAlertaTopo(msg, tipo) {
                if (!alertEl || !msg) return;
                alertEl.textContent = msg;
                alertEl.className = 'show ' + tipo;
                if (tipo === 'ok') {
                    setTimeout(function () {
                        if (alertEl.className.indexOf('ok') !== -1) {
                            alertEl.className = '';
                            alertEl.textContent = '';
                        }
                    }, 8000);
                }
            }

            function executarUmaReimpressao(noNota, impressora, csrf) {
                var formData = new FormData();
                formData.append('acao', 'executar');
                formData.append('opcao', '1');
                formData.append('entrada', noNota);
                formData.append('impressora', impressora);
                formData.append('tipo_cr1', '0');
                formData.append('csrf_token', csrf);
                return fetch('reimpressaoNF.php', {
                    method: 'POST',
                    body: formData,
                    signal: typeof AbortSignal !== 'undefined' && AbortSignal.timeout ? AbortSignal.timeout(120000) : undefined
                })
                    .then(function (response) {
                        var ct = response.headers.get('content-type');
                        if (!ct || ct.indexOf('application/json') === -1) {
                            return response.text().then(function () {
                                throw new Error('Resposta inválida do servidor.');
                            });
                        }
                        if (!response.ok) {
                            throw new Error('Erro HTTP ' + response.status);
                        }
                        return response.json();
                    })
                    .then(function (data) {
                        if (data && data.success) {
                            return { ok: true, message: data.message || 'Reimpressão enviada.' };
                        }
                        return { ok: false, error: (data && data.error) ? data.error : 'Falha na reimpressão.' };
                    })
                    .catch(function (e) {
                        return { ok: false, error: e.message || 'Erro de rede ou timeout.' };
                    });
            }

            function botaoPorNoNota(noNota) {
                if (typeof CSS !== 'undefined' && typeof CSS.escape === 'function') {
                    return document.querySelector('.btn-reimprimir[data-no-nota="' + CSS.escape(noNota) + '"]');
                }
                var found = null;
                document.querySelectorAll('.btn-reimprimir').forEach(function (b) {
                    if (b.getAttribute('data-no-nota') === noNota) {
                        found = b;
                    }
                });
                return found;
            }

            function setBloqueioUi(bloquear) {
                if (impressoraEl) impressoraEl.disabled = bloquear;
                if (btnTodas) btnTodas.disabled = bloquear || listaNoNotas.length === 0;
                document.querySelectorAll('.btn-reimprimir').forEach(function (b) {
                    b.disabled = bloquear;
                });
            }

            document.querySelectorAll('.btn-reimprimir').forEach(function (btn) {
                btn.addEventListener('click', function () {
                    var noNota = btn.getAttribute('data-no-nota');
                    var impressora = impressoraEl ? impressoraEl.value : '';
                    var csrf = csrfEl ? csrfEl.value : '';
                    var msgDiv = btn.parentElement ? btn.parentElement.querySelector('.msg-linha') : null;

                    if (!noNota || !impressora || !csrf) {
                        if (msgDiv) {
                            msgDiv.textContent = 'Dados incompletos.';
                            msgDiv.className = 'msg-linha err';
                        }
                        return;
                    }

                    btn.disabled = true;
                    if (msgDiv) {
                        msgDiv.textContent = 'Enviando…';
                        msgDiv.className = 'msg-linha';
                    }

                    executarUmaReimpressao(noNota, impressora, csrf).then(function (res) {
                        btn.disabled = false;
                        if (res.ok) {
                            if (msgDiv) {
                                msgDiv.textContent = '';
                                msgDiv.className = 'msg-linha';
                            }
                            mostrarAlertaTopo(res.message, 'ok');
                        } else {
                            if (msgDiv) {
                                var err = res.error;
                                msgDiv.textContent = err.length > 80 ? err.slice(0, 80) + '…' : err;
                                msgDiv.className = 'msg-linha err';
                            }
                            mostrarAlertaTopo(res.error, 'err');
                        }
                    });
                });
            });

            if (btnTodas && listaNoNotas.length > 0) {
                btnTodas.addEventListener('click', function () {
                    var impressora = impressoraEl ? impressoraEl.value : '';
                    var csrf = csrfEl ? csrfEl.value : '';
                    if (!impressora || !csrf) {
                        mostrarAlertaTopo('Selecione a impressora e recarregue a página se o token expirou.', 'err');
                        return;
                    }

                    setBloqueioUi(true);
                    var i = 0;

                    function proximo() {
                        if (i >= listaNoNotas.length) {
                            setBloqueioUi(false);
                            mostrarAlertaTopo('Concluído: ' + listaNoNotas.length + ' nota(s) enviada(s) para reimpressão.', 'ok');
                            return;
                        }
                        var noNota = listaNoNotas[i];
                        var n = i + 1;
                        var total = listaNoNotas.length;
                        mostrarAlertaTopo('Reimprimindo ' + n + ' de ' + total + ' (no. nota ' + noNota + ')…', 'info');

                        var btnLinha = botaoPorNoNota(noNota);
                        var msgDiv = btnLinha && btnLinha.parentElement ? btnLinha.parentElement.querySelector('.msg-linha') : null;
                        if (msgDiv) {
                            msgDiv.textContent = 'Fila ' + n + '/' + total + '…';
                            msgDiv.className = 'msg-linha';
                        }

                        executarUmaReimpressao(noNota, impressora, csrf).then(function (res) {
                            if (res.ok) {
                                if (msgDiv) {
                                    msgDiv.textContent = '';
                                    msgDiv.className = 'msg-linha';
                                }
                                i += 1;
                                proximo();
                            } else {
                                setBloqueioUi(false);
                                if (msgDiv) {
                                    var err = res.error;
                                    msgDiv.textContent = err.length > 80 ? err.slice(0, 80) + '…' : err;
                                    msgDiv.className = 'msg-linha err';
                                }
                                mostrarAlertaTopo('Interrompido no item ' + n + ' de ' + total + ' (no. nota ' + noNota + '): ' + res.error, 'err');
                            }
                        });
                    }

                    proximo();
                });
            }
        })();
    </script>
    <?php endif; ?>
</body>
</html>
