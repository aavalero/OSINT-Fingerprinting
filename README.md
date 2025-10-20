# 🕵️‍♂️ Enumeración de Dominios y Análisis de Cabeceras

Este proyecto permite realizar **enumeración pasiva y activa de dominios**, así como **análisis de encabezados HTML** mediante **Ngrok**.

---

## 🌐 Enumeración Pasiva y Activa

> Realiza un reconocimiento completo de un dominio utilizando múltiples herramientas de análisis.

### 🚀 Ejecución

Ejecuta el script principal:

```bash
python3 enumeracion_dominio.py
```

Se solicitará que ingreses un dominio.  
El script generará un reporte con el siguiente formato:

```
nombre_del_dominio:fecha_hora
```

📂 El archivo se guarda en la misma ruta donde se ejecuta el script.

---

### 🧰 Herramientas Utilizadas

El reporte incluirá información obtenida de las siguientes fuentes:

| Herramienta | Descripción breve |
|--------------|-------------------|
| **WHOIS** | Información de registro del dominio |
| **crt.sh** | Certificados SSL asociados |
| **HOST** | Resolución de nombres |
| **NSLOOKUP** | Consulta de registros DNS |
| **DNSRECON** | Reconocimiento DNS |
| **SUBLISTER** | Enumeración de subdominios |

🔎 Además, se añaden registros adicionales:  
**CNAME**, **AAAA** y **PTR**

---

## 🧪 Análisis de Encabezado HTML con NGROK

> Captura cabeceras HTTP en conexiones remotas utilizando un túnel Ngrok.

### ⚙️ Pasos

1. **Ejecutar el script de captura:**

   ```bash
   python3 captura_cabeceras.py --target https://example.com --port 80 --outfile logs/capture.jsonl
   ```

2. **Iniciar Ngrok en otro terminal:**

   ```bash
   ngrok http 80
   ```

3. **Acceder desde otra máquina** a la URL proporcionada por Ngrok, por ejemplo:

   ```
   https://nonfestive-coralee-unmashed.ngrok-free.dev
   ```

4. 🧾 Se generarán **2 archivos** en la carpeta `./logs/`:
   - `capture.jsonl` → cabeceras capturadas  
   - `summary.log` → resumen de la conexión

---

## 📁 Estructura del Proyecto

```
📦 proyecto_enumeracion
 ┣ 📜 enumeracion_dominio.py
 ┣ 📜 captura_cabeceras.py
 ┣ 📁 logs/
 ┃ ┣ 📄 capture.jsonl
 ┃ ┗ 📄 summary.log
 ┗ 📄 README.md
```

---

## 💡 Recomendaciones

- Ejecuta los scripts con privilegios adecuados (algunas consultas DNS lo requieren).  
- Usa entornos virtuales (`venv`) para aislar dependencias.  
- Asegúrate de tener **Ngrok** instalado y autenticado con tu cuenta.

---

## 🧩 Requisitos

- Python 3.8+
- Ngrok
- Librerías recomendadas:
  ```bash
  pip install requests dnspython whois
  ```

---

> 🛠️ Proyecto creado con fines educativos y de auditoría ética.
