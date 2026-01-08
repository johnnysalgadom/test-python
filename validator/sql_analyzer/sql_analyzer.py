from core.constants import SQL_KEYWORDS, RULE_VALIDATION_SQL, RULE_VALIDATION_CODE, DIALECT_POSTGRES, DIALECT_MYSQL, DIALECT_ORACLE, DIALECT_TSQL
from models.models import Rule, ClientRule, UserRule
import re
from sqlalchemy.orm import Session
from sqlalchemy import or_, and_
import sqlparse
from sqlparse.sql import TokenList
from sqlparse import tokens as T
import sqlglot
from sqlglot import expressions as exp
from typing import List, Dict, Optional, Tuple


class SQLAnalyzer:

    # -------------------------------------------------------------
    # 📌 Lista robusta de funciones SQL para evitar falsos positivos
    # -------------------------------------------------------------
    SQL_FUNCTIONS = {
        "SUM", "MAX", "MIN", "AVG", "COUNT",
        "LEN", "LEFT", "RIGHT", "SUBSTRING",
        "LTRIM", "RTRIM", "LOWER", "UPPER",
        "ROUND", "CAST", "CONVERT",
        "COALESCE", "ISNULL",
        "DATEDIFF", "DATEADD", "GETDATE",
        "ROW_NUMBER", "RANK", "DENSE_RANK",
        "CASE", "WHEN", "THEN", "ELSE", "END"
    }

    # -------------------------------------------------------------
    # Regex estricta para nombres de tabla
    # -------------------------------------------------------------
    TABLE_NAME_RE = re.compile(
        r"""
        ^
        (?P<schema>\[?[A-Za-z_][A-Za-z0-9_]*\]?|`[^`]+`|"[^"]+")?
        \s*\.?\s*
        (?P<table>\[?[A-Za-z_][A-Za-z0-9_]*\]?|`[^`]+`|"[^"]+")
        $
        """,
        re.VERBOSE | re.IGNORECASE
    )

    EXECUTABLE_RE = re.compile(
        r"^(BEGIN\b|INSERT\b|UPDATE\b|DELETE\b|CREATE\b|ALTER\b|SELECT\b|MERGE\b|TRUNCATE\b|EXEC\b|DECLARE\b)",
        re.IGNORECASE,
    )

    # -------------------------------------------------------------
    # INIT
    # -------------------------------------------------------------
    def __init__(self, db: Session, encoding: str, user_id: int, client_id: int = None, dialect: str = DIALECT_TSQL):
        self.db = db
        self.user_id = user_id
        self.client_id = client_id
        self.encoding = encoding
        self.dialect = dialect

        self.internal_rules_map = {
            "check_encoding_ansi": self.check_encoding_ansi,
            "check_uppercase_keywords": self.check_uppercase_keywords,
            "check_use_database": self.check_use_database,
            "check_header": self.check_header,
            "check_select_star": self.check_select_star,
            "check_commit_outside_block": self.check_commit_outside_block,
            "check_begin_end_balance": self.check_begin_end_balance,
            "check_transaction_balance": self.check_transaction_balance,
            "check_transaction_in_try_block": self.check_transaction_in_try_block,
            "validar_owner_en_multitablas": self.validar_owner_en_multitablas,
            "check_naming_conventions": self.check_naming_conventions,
            "check_excessive_or_clauses": self.check_excessive_or_clauses,
        }

        self.rules = self.load_rules()

    # -------------------------------------------------------------
    # Cargar reglas desde BD
    # -------------------------------------------------------------
    def load_rules(self):
        db_rules = []

        if self.db:
            base_query = self.db.query(Rule).filter(
                Rule.validation_type == RULE_VALIDATION_SQL,
                Rule.status == 1
            )

            if self.client_id:
                base_query = base_query.outerjoin(ClientRule, Rule.id == ClientRule.rule_id).filter(
                    or_(
                        and_(ClientRule.client_id == self.client_id, ClientRule.status == 1),
                        ClientRule.client_id == None
                    )
                )

            if self.user_id:
                base_query = base_query.outerjoin(UserRule, Rule.id == UserRule.rule_id).filter(
                    or_(
                        and_(UserRule.user_id == self.user_id, UserRule.status == 1),
                        UserRule.user_id == None
                    )
                )

            db_rules = base_query.distinct().all()

        formatted = []
        for rule in db_rules:
            formatted.append({
                "id": f"{rule.rule_code}",
                "description": rule.description,
                "method": rule.method,
                "pattern": rule.pattern,
                "type": rule.rule_type,
                "severity": rule.severity,
                "recommendation": rule.recommendation,
                "enabled": True
            })
        return formatted

    # -------------------------------------------------------------
    # REGLA: encoding ANSI
    # -------------------------------------------------------------
    def check_encoding_ansi(self, content: str):
        if self.dialect == DIALECT_TSQL:
            if self.encoding is None or self.encoding.lower() not in ["windows-1252", "iso-8859-1", "latin-1"]:
                return [{
                    "description": "The file is not ANSI encoded",
                    "recommendation": "Convert to ANSI."
                }]
        else:
            if self.encoding is None or self.encoding.lower() not in ["utf-8"]:
                return [{
                    "description": "The file is not UTF-8 encoded",
                    "recommendation": "Convert to UTF-8."
                }]

        return []

    # -------------------------------------------------------------
    # REGLA: keywords en mayúsculas
    # -------------------------------------------------------------
    def check_uppercase_keywords(self, content: str):
        issues = []
        parsed = sqlparse.parse(content)

        def _inspect(tokens):
            for token in tokens:
                if token.is_whitespace or token.ttype in (T.Comment.Single, T.Comment.Multiline, T.Literal.String.Single):
                    continue
                if isinstance(token, TokenList):
                    _inspect(token.tokens)
                    continue
                v = token.value.strip()
                if not v:
                    continue
                if token.ttype in (T.Keyword, T.DML, T.DDL) or v.upper() in SQL_KEYWORDS:
                    if v.upper() in SQL_KEYWORDS and not v.isupper():
                        issues.append({
                            "description": f"Keyword '{v}' must be in uppercase",
                            "recommendation": f"Use '{v.upper()}'"
                        })

        for stmt in parsed:
            _inspect(stmt.tokens)
        return issues

    # -------------------------------------------------------------
    # REGLA: USE DATABASE
    # -------------------------------------------------------------
    def check_use_database(self, content: str):
        issues = []
        lines = content.splitlines()
        first = None

        if self.dialect in (DIALECT_MYSQL, DIALECT_TSQL, DIALECT_POSTGRES):

            for l in lines:
                s = l.strip()
                if not s or s.startswith("--"):
                    continue
                first = s
                break

            if not first:
                return [{
                    "description": "The script is empty or only contains comments.",
                    "recommendation": ""
                }]

            if not re.match(r"^USE\s+\[?[A-Za-z0-9_\-]+\]?\s*;?$", first, re.IGNORECASE):
                issues.append({
                    "description": "The script must begin with 'USE database'.",
                    "recommendation": "Add USE <BD> at the beginning."
                })

        return issues

    # -------------------------------------------------------------
    # REGLA: HEADER - U CONT
    # -------------------------------------------------------------
    def check_header(self, content: str) -> Tuple[List[str], Dict[str, Optional[str]]]:
        """
        Valida cabecera con etiquetas en cualquier orden.
        Retorna (issues, header_map).
        """
        issues: List[str] = []
        header_map: Dict[str, Optional[str]] = {
            "NOMBRE": None, "FECHA": None, "AUTOR": None, "OBJETIVO": None,
            "NRO": None, "USUARIO": None, "MODIFICACION": None
        }

        # 1) recolectar comentarios antes de la primera sentencia ejecutable (ignora USE/GO)
        comment_fragments = self._collect_comment_blocks_before_exec(content)
        if not comment_fragments:
            issues.append({
                "description": "No documentation header was detected in the first few lines of the script.",
                "recommendation": ""
                })
            return issues, header_map

        # unir todo el texto de cabecera en un único bloque y normalizar
        header_text = "\n".join(comment_fragments)
        # reemplazar tabs por un separador común y colon/ - por separador también
        header_text_norm = re.sub(r"[\t]+", " : ", header_text)
        header_text_norm = re.sub(r"[:\-]{1,}", " : ", header_text_norm)
        header_text_norm_up = header_text_norm.upper()

        # 2) extraer etiquetas y valores: aceptamos formatos:
        # NOMBRE: valor    NOMBRE\tvalor    NOMBRE - valor    NOMBRE valueOnSameLine
        # usamos regex por línea
        # separamos por líneas para extraer valores por etiqueta
        lines = [ln.strip() for ln in header_text_norm_up.splitlines() if ln.strip()]

        # patrón para encontrar "LABEL : value"
        kv_pattern = re.compile(r"\b(NOMBRE|FECHA|AUTOR|OBJETIVO|NRO|USUARIO|MODIFICACION)\b\s*[:]\s*(.+)", re.IGNORECASE)

        for ln in lines:
            # si la línea contiene las 4 columnas de subcabecera en ALTER (NRO FECHA USUARIO MODIFICACION)
            if all(re.search(rf"\b{lbl}\b", ln, re.IGNORECASE) for lbl in ["NRO", "FECHA", "USUARIO", "MODIFICACION"]):
                # marcar que existen estas etiquetas (no extraemos valores de la tabla de cambios aquí)
                header_map["NRO"] = header_map["NRO"] or ""
                header_map["USUARIO"] = header_map["USUARIO"] or ""
                header_map["MODIFICACION"] = header_map["MODIFICACION"] or ""
                header_map["FECHA"] = header_map["FECHA"] or header_map.get("FECHA")
                continue

            m = kv_pattern.search(ln)
            if m:
                key = m.group(1).upper()
                val = m.group(2).strip()
                # cortar si hay otras etiquetas pegadas
                val = re.split(r"\b(NOMBRE|FECHA|AUTOR|OBJETIVO|NRO|USUARIO|MODIFICACION)\b", val, flags=re.IGNORECASE)[0].strip(" :;-")
                header_map[key] = val if val else None
                continue

            # búsqueda más flexible si la etiqueta aparece sola en la línea (ej. 'AUTOR' en una columna)
            for lbl in header_map.keys():
                if re.match(rf"^\s*{lbl}\s*$", ln, re.IGNORECASE):
                    header_map[lbl] = header_map[lbl] or None

        # 3) detectar tipo de script (CREATE / ALTER / DML) — usamos todo el contenido para detectar
        is_create_obj = bool(re.search(r"\bCREATE\s+(PROCEDURE|FUNCTION|TRIGGER)\b", content, re.IGNORECASE))
        is_alter_obj  = bool(re.search(r"\bALTER\s+(PROCEDURE|FUNCTION|TRIGGER)\b", content, re.IGNORECASE))
        is_object_script = is_create_obj or is_alter_obj

        # 4) Validaciones según tipo
        if is_create_obj:
            required = ["NOMBRE", "FECHA", "AUTOR", "OBJETIVO"]
            missing = [r for r in required if not header_map.get(r)]
            if missing:
                issues.append(f"Incomplete header for CREATE: missing fields {', '.join(missing)}.")
        elif is_alter_obj:
            required = ["NOMBRE", "FECHA", "AUTOR", "OBJETIVO"]
            missing = [r for r in required if not header_map.get(r)]
            if missing:
                issues.append(f"Incomplete header for ALTER: missing fields {', '.join(missing)}.")
            # subcabecera validations: si no están las etiquetas, buscar fila encabezado de columnas
            sub_labels = ["NRO", "FECHA", "USUARIO", "MODIFICACION"]
            found_sub = {lbl: bool(header_map.get(lbl)) for lbl in sub_labels}
            # además revisar si existe una linea con los nombres de columnas
            found_row = any(
                all(re.search(rf"\b{lbl}\b", ln, re.IGNORECASE) for lbl in sub_labels)
                for ln in lines
            )
            if not (all(found_sub.values()) or found_row):
                issues.append({
                    "description": "The ALTER modifications subheading is missing. It must include: NRO, FECHA, USUARIO, MODIFICACION.",
                    "recommendation": ""
                    })
        else:
            # DML: requerir FECHA, AUTOR, OBJETIVO
            required = ["FECHA", "AUTOR", "OBJETIVO"]
            missing = [r for r in required if not header_map.get(r)]
            if missing:
                issues.append({
                    "description": f"Incomplete header for DML: missing fields {', '.join(missing)}.",
                    "recommendation": ""
                    })

        return issues

    # -------------------------------------------------------------
    # REGLA: SELECT *
    # -------------------------------------------------------------
    def check_select_star(self, content):
        if re.search(r"\bSELECT\s+\*\b", content, re.IGNORECASE):
            return [{
                "description": "Evitar SELECT *",
                "recommendation": "Especificar columnas."
            }]
        return []

    # -------------------------------------------------------------
    # REGLA: COMMIT fuera de bloque
    # -------------------------------------------------------------
    def check_commit_outside_block(self, content):
        commits = [m.start() for m in re.finditer(r"\bCOMMIT\b", content, re.IGNORECASE)]
        if commits and not re.search(r"\bBEGIN\b.*?\bEND\b", content, re.IGNORECASE | re.DOTALL):
            return [{
                "description": "COMMIT outside block BEGIN...END",
                "recommendation": ""
            }]
        return []

    # -------------------------------------------------------------
    # REGLA: Balance BEGIN/END
    # -------------------------------------------------------------
    def check_begin_end_balance(self, content):
        clean = re.sub(r"(--[^\n]*|'.*?'|\".*?\")", "", content)
        begins = re.findall(r"\bBEGIN\b(?!\s+(?:TRAN|TRANSACTION))", clean, flags=re.IGNORECASE)
        ends = []

        for m in re.finditer(r"\bEND\b", clean, flags=re.IGNORECASE):
            before = clean[max(0, m.start() - 15):m.start()]
            if not re.search(r"\b(WHEN|THEN|ELSE)\b", before, re.IGNORECASE):
                ends.append(m)

        if len(begins) != len(ends):
            return [{
                "description": f"Imbalance between BEGIN ({len(begins)}) and END ({len(ends)}).",
                "recommendation": ""
            }]
        return []

    # -------------------------------------------------------------
    # REGLA: Balance transacciones
    # -------------------------------------------------------------
    def check_transaction_balance(self, content):
        begin = len(re.findall(r"\bBEGIN\s+(?:TRAN|TRANSACTION)\b", content))
        commits = len(re.findall(r"\bCOMMIT\b", content))
        rollbacks = len(re.findall(r"\bROLLBACK\b", content))

        if begin > (commits + rollbacks):
            return [{
                "description": "Open transactions without closure.",
                "recommendation": "Use COMMIT OR ROLLBACK"
            }]
        return []

    # -------------------------------------------------------------
    # REGLA: TRY-CATCH
    # -------------------------------------------------------------
    def check_transaction_in_try_block(self, content):
        issues = []
        txt = re.sub(r"\s+", " ", content.upper())
        try_pos = [m.start() for m in re.finditer(r"BEGIN TRY", txt)]
        tran_pos = [m.start() for m in re.finditer(r"BEGIN (TRAN|TRANSACTION)", txt)]

        for pos in tran_pos:
            inside = False
            for tpos in try_pos:
                end_m = re.search(r"END TRY", txt[tpos:])
                if end_m:
                    end_t = tpos + end_m.start()
                    if tpos < pos < end_t:
                        inside = True
                        break
            if not inside:
                issues.append({
                    "description": "BEGIN TRAN is not within TRY-CATCH",
                    "recommendation": ""
                })
        return issues

    # -------------------------------------------------------------
    # ✔ Normalizador corregido (evita funciones SQL)
    # -------------------------------------------------------------
    def _normalize_table_token(self, token: str) -> Optional[str]:
        token = token.strip().rstrip(",;")

        if token.startswith("("):
            return None

        head = token.split()[0].split("(")[0].upper()
        if head in SQLAnalyzer.SQL_FUNCTIONS:
            return None

        if "(" in token and ")" in token:
            return None

        m = self.TABLE_NAME_RE.match(token)
        if not m:
            return None

        return m.group(0)

    # -------------------------------------------------------------
    # REGLA: Owner en multi-tablas
    # -------------------------------------------------------------
    # -------------------------------------------------------------
    # Helper: obtener tablas reales de una query usando sqlglot
    # - Ignora alias
    # - Ignora nombres de CTE (WITH cte AS (...))
    # - Incluye tablas dentro de subqueries y CTEs
    # -------------------------------------------------------------
    def _get_tables_from_query(self, query: exp.Expression) -> List[Tuple[str, Optional[str]]]:
        """
        Retorna lista de (table_name, schema_name) para una expresión de tipo
        SELECT / INSERT / UPDATE / DELETE / MERGE.
        - Ignora nombres de CTE como si fueran tablas físicas.
        """
        tables: List[Tuple[str, Optional[str]]] = []

        # 1) Nombres de CTE visibles para esta query
        cte_names: set[str] = set()
        with_ = query.find_ancestor(exp.With)
        if with_:
            for cte in with_.find_all(exp.CTE):
                # alias_or_name da el nombre de la CTE
                name = cte.alias_or_name
                if name:
                    cte_names.add(name.lower())

        # 2) Todas las tablas referenciadas en la query
        for tbl in query.find_all(exp.Table):
            name = tbl.name  # nombre de tabla (sin schema)
            if not name:
                continue

            # si el nombre coincide con una CTE, no es tabla física
            if name.lower() in cte_names:
                continue

            schema = None
            if tbl.args.get("db"):
                # db = schema (owner)
                schema = tbl.args["db"].name

            tables.append((name, schema))

        return tables

    # -------------------------------------------------------------
    # REGLA: Owner/schema obligatorio cuando hay múltiples tablas
    # Soporta:
    #  - Subqueries
    #  - CTEs (WITH ...)
    #  - SELECT / INSERT / UPDATE / DELETE / MERGE
    # Usando sqlglot para parseo fiable.
    # -------------------------------------------------------------
    def validar_owner_en_multitablas(self, content: str):
        issues = []

        if not content or not content.strip():
            return issues

        # Intentamos parsear todo el script (puede tener varios statements)
        try:
            # dialect="t-sql" si trabajas con SQL Server; ajusta si usas otro
            trees = sqlglot.parse(content)
        except Exception as e:
            # Si no se puede parsear, no forzamos la regla para evitar falsos positivos
            # (puedes loguear el error si quieres)
            # print(f"sqlglot parse error: {e}")
            return issues
        
        # Recorremos cada árbol (statement) del script
        for tree in trees:
            # Por cada sentencia relevante (Select, Insert, Update, Delete, Merge)
            for node in tree.walk():
                if not isinstance(node, (exp.Select, exp.Insert, exp.Update, exp.Delete, exp.Merge)):
                    continue

                tables = self._get_tables_from_query(node)

                # Quitamos duplicados por (schema, nombre)
                norm = {}
                for name, schema in tables:
                    key = (schema.lower() if schema else None, name.lower())
                    if key not in norm:
                        norm[key] = (name, schema)

                uniq_tables = list(norm.values())

                # Si solo hay una tabla física, no aplica la regla
                if len(uniq_tables) <= 1:
                    continue

                # Si hay más de una, TODAS deben tener schema
                missing_schema = set()
                for name, schema in uniq_tables:
                    if not schema:
                        missing_schema.add(name)

                for tbl in sorted(missing_schema):
                    issues.append({
                        "description": f"The table '{tbl}' must include owner/schema when there are multiple tables in the query.",
                        "recommendation": "Use the format schema.table (for example, dbo.MyTable)."
                    })

        return issues

    # -------------------------------------------------------------
    # Otras reglas: naming conventions
    # -------------------------------------------------------------
    def check_naming_conventions(self, content: str):
        # (Se deja sin cambios)
        return []

    # -------------------------------------------------------------
    # REGLA: Exceso OR
    # -------------------------------------------------------------
    def check_excessive_or_clauses(self, sql: str):
        clean = re.sub(r"(--.*?$)|(/\*.*?\*/)|('.*?')", "", sql, flags=re.DOTALL | re.MULTILINE)
        c = len(re.findall(r"\bOR\b", clean, re.IGNORECASE))
        if c > 3:
            return [{
                "description": f"Excessive use of OR ({c})",
                "recommendation": "Consider using IN, EXISTS or JOIN"
            }]
        return []

    # -------------------------------------------------------------
    # Reglas dinámicas (JSON en BD)
    # -------------------------------------------------------------
    def run_dynamic_rules(self, sql: str):
        results = []
        for rule in self.rules:
            if rule.get("pattern") and re.search(rule["pattern"], sql):
                results.append({
                    "rule_id": rule["id"],
                    "description": rule["description"],
                    "severity": rule["severity"],
                    "recommendation": rule["recommendation"]
                })
        return results

    # -------------------------------------------------------------
    # Motor principal FINAL
    # -------------------------------------------------------------
    def analyze(self, sql: str):
        results = []
        for rule in self.rules:
            if rule["type"] == "internal":
                fn = self.internal_rules_map.get(rule["method"])
                if fn:
                    for issue in fn(sql):
                        results.append({
                            "rule_id": rule["id"],
                            "description": issue["description"],
                            "severity": rule["severity"],
                            "recommendation": issue["recommendation"] or rule["recommendation"]
                        })

            elif rule["type"] == "pattern":
                results += self.run_dynamic_rules(sql)

        return results
