import os
import time
import uuid
import socket
import subprocess
import traceback

from tqdm import tqdm
from lxml import etree

## self-defined module
from sysmon.sysmon_parsing_rule import *
from utils.database_util import *

import re

_illegal_xml_chars_re = re.compile(r'[\x00-\x08\x0B\x0C\x0E-\x1F]')

def clean_element_text(element):
    for node in element.iter():
        if node.text:
            node.text = _illegal_xml_chars_re.sub('', node.text)
        if node.tail:
            node.tail = _illegal_xml_chars_re.sub('', node.tail)



def initialize_tables():
    conn, cursor = connect_DB()
    try:
        ## Create a table for storing host ID mapping
        sql = """
            CREATE TABLE IF NOT EXISTS RegisteredHost (
                "HostId" SERIAL PRIMARY KEY,
                "HostName" TEXT NOT NULL,
                "MacAddress" TEXT UNIQUE NOT NULL,
                "RegisteredAt" TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
        """
        cursor.execute(sql)
        print(f"✅ Table RegisteredHost initialized.")

        ## Create tables for storing event
        for event_id, table_name in event_id_table_mapping.items():
            columns = event_id_column_mapping.get(event_id, [])
            if not columns:
                continue  
    
            ## Map each column to its data type
            column_definitions = [f'"HostId" INTEGER REFERENCES RegisteredHost ("HostId")']  ## To identify the host
            column_definitions += [f'"{col}" {event_column_type_mapping.get(col, "TEXT")}' for col in columns]
            sql = f"CREATE TABLE IF NOT EXISTS {table_name} ({', '.join(column_definitions)})"
            
            cursor.execute(sql)
            print(f"✅ Table {table_name} initialized.")
    
        ## Create a table for storing process ID mapping
        sql = """
            CREATE TABLE IF NOT EXISTS ProcessMapping (
                "HostId" INTEGER REFERENCES RegisteredHost("HostId"),
                "ProcessGuid" TEXT PRIMARY KEY,
                "ProcessId" INTEGER,
                "Image" TEXT,
                "UtcTime" TIMESTAMP
            );
        """
        cursor.execute(sql)
        print(f"✅ Table ProcessMapping initialized.")
    
        conn.commit()
    except Exception as e:
        conn.rollback()
        raise RuntimeError(f"❌ Table initialization failed")
    finally:
        close_DB(conn, cursor)

def get_event():
    cmd = " WEVTUtil query-events \"Microsoft-Windows-Sysmon/Operational\"\
         /format:xml /e:sysmonview > eventlog.xml"
    process = subprocess.Popen(["powershell", "-Command", cmd], shell=True)
    
    with tqdm(total=100, desc="Extracting event logs") as pbar:
        progress = 0
        while process.poll() is None:  
            time.sleep(0.1)
            progress += 1
            pbar.update(1)
        pbar.n = 100
        pbar.refresh()

def parse_event(host_id, event_id, event_data):
    ns = namespace
    # print(etree.tostring(event_data, pretty_print=True).decode())
    
    table = event_id_table_mapping.get(event_id)
    cols = event_id_column_mapping.get(event_id)
    
    sql = f"""
        INSERT INTO {table} ({", ".join(['"HostId"'] + [f'"{col}"' for col in cols])})
        VALUES ({", ".join(["%s"] * (len(cols) + 1))});
    """
    values = (host_id,) + tuple(
        event_data.findtext(f"{ns}Data[@Name='{col}']") for col in cols
    )
    
    ## If ProcessGuid exists in event_data, insert the process mapping in ProcessMapping.
    process_sql = None
    process_values = None
    if "ProcessGuid" in cols:
        process_sql = """
            INSERT INTO ProcessMapping ("HostId", "ProcessGuid", "ProcessId", "Image", "UtcTime")
            VALUES (%s, %s, %s, %s, %s)
            ON CONFLICT ("ProcessGuid") DO NOTHING;
        """
        
        process_values = (
            host_id,
            event_data.findtext(f"{ns}Data[@Name='ProcessGuid']"),
            event_data.findtext(f"{ns}Data[@Name='ProcessId']"),
            event_data.findtext(f"{ns}Data[@Name='Image']"),
            event_data.findtext(f"{ns}Data[@Name='UtcTime']")
        ) 
    return sql, values, process_sql, process_values

def import_event(host_id):
    log_path = "eventlog.xml"
    ns = "{http://schemas.microsoft.com/win/2004/08/events/event}"
    cnt = 0 #Initialize the counter
    try:
        context = etree.iterparse(log_path, events=("end",), tag=f"{ns}Event")
        
        conn, cursor = connect_DB()

        for _, element in context:
            clean_element_text(element)
            
            event_sys_info = element.find(f"{ns}System")
            event_data = element.find(f"{ns}EventData")
            
            if event_sys_info is not None and event_data is not None:
                event_id = int(event_sys_info.find(f"{ns}EventID").text)
                
                sql, values, process_sql, process_values = parse_event(host_id, event_id, event_data)
                
                if sql and values:
                    cursor.execute(sql, values)
                    cnt += 1

                if process_sql and process_values:
                    cursor.execute(process_sql, process_values)
                    
            
            element.clear()

        conn.commit()
        print(f"✅ Successfully processed {cnt} events.")
        
    except Exception as e:
        conn.rollback()
        raise RuntimeError(f"Error parsing XML: {e}")
        traceback.print_exc()
    finally:
        close_DB(conn, cursor)
        
def register_host():
    conn, cursor = connect_DB()
    host_name = socket.gethostname()
    mac = uuid.getnode()
    mac_address = ':'.join([f'{(mac >> elements) & 0xff:02x}' for elements in range(40, -1, -8)])
    
    try:
        cursor.execute("""
            SELECT "HostId", "RegisteredAt" FROM RegisteredHost
            WHERE "MacAddress" = %s;
        """, (mac_address,))
        existing = cursor.fetchone()

        if existing:
            host_id, registered_at = existing
            print(f"{host_name} already registered at {registered_at}. Host ID is {host_id}")
            return host_id
        
        sql = """
            INSERT INTO RegisteredHost ("HostName", "MacAddress")
            VALUES (%s, %s)
            RETURNING "HostId", "RegisteredAt";
        """
        
        cursor.execute(sql, (host_name, mac_address))
        result = cursor.fetchone()
        host_id, registered_at = result
        print(f"{host_name} registered successfully at {registered_at}. Host ID is {host_id}.")
    
        conn.commit()
    except Exception as e:
        conn.rollback()
        raise RuntimeError(f"Host registration failed: {e}")
        traceback.print_exc()
    finally:
        close_DB(conn, cursor)
    
    return host_id
    
if __name__ == "__main__":
    initialize_tables()
    host_id = register_host()
    get_event()
    start_time = time.time()
    import_event(host_id)
    end_time = time.time()
    execution_time = end_time - start_time
    print(f"Execution Time: {execution_time:.3f} secs")
