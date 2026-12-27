//! Decode the tables independently, using only column positions to identify names.
use super::*;

const TEXT_COLUMNS: [(&str, usize); 6] = [
    ("rows", 5),
    ("tools", 1),
    ("cache_changes", 1),
    ("wake_ups", 2),
    ("start_parts", 5),
    ("file_reads", 2),
];

pub(in crate::context_composition::v2::window_upload) fn inline_names(mut body: Value) -> Value {
    let Some(names) = body.as_object_mut().unwrap().remove("names") else {
        return body;
    };
    let text = |cell: &mut Value| {
        if !cell.is_null() {
            *cell = names[cell.as_u64().unwrap() as usize].clone();
            assert!(cell.is_string());
        }
    };
    for unit in body["units"].as_array_mut().unwrap() {
        for (key, width) in TEXT_COLUMNS {
            if let Some(Value::Array(table)) = unit.get_mut(key) {
                let width = if key == "file_reads" && table.len() == 17 {
                    10
                } else {
                    width
                };
                for column in table.iter_mut().skip(1).take(width) {
                    match column {
                        Value::Array(cells) => cells.iter_mut().for_each(text),
                        cell => text(cell),
                    }
                }
            }
        }
    }
    body
}

pub(in crate::context_composition::v2::window_upload) fn decode(body: &Value) -> Value {
    if body.get("names").is_none() {
        return body.clone();
    }
    let mut body = inline_names(body.clone());
    for unit in body["units"].as_array_mut().unwrap() {
        for (key, _) in TEXT_COLUMNS {
            let Some(Value::Array(table)) = unit.get_mut(key) else {
                continue;
            };
            let n = table[0].as_u64().unwrap() as usize;
            if n == 0 {
                assert_eq!(table.len(), 1);
            }
            let mut rows = vec![Vec::new(); n];
            for column in &table[1..] {
                if let Value::Array(cells) = column {
                    assert_eq!(cells.len(), n);
                    assert!(cells.windows(2).any(|pair| pair[0] != pair[1]));
                    for (row, cell) in rows.iter_mut().zip(cells) {
                        row.push(cell.clone());
                    }
                } else {
                    for row in &mut rows {
                        row.push(column.clone());
                    }
                }
            }
            *table = rows.into_iter().map(Value::Array).collect();
        }
    }
    body
}

#[test]
fn worked_example_round_trips_every_table() {
    let rows = json!({
        "rows": [
            ["file_tool","Read",null,"py","claude-opus-5-6",2,1300,1300,2600,0,0,0,0,2,1797501600000_i64,1300,0,2600,1300,0,0,0],
            ["shell_read","Bash","cat",null,"claude-opus-5-6",1,80,80,80,0,0,0,0,3,1797501600000_i64,80,0,80,80,0,0,0],
            ["start_fixed_front",null,null,null,"claude-opus-5-6",0,9000,0,27000,0,0,0,0,0,1797501600000_i64,9000,0,18000,9000,0,0,0],
            ["not_placed",null,null,null,"claude-opus-5-6",0,0,0,0,0,0,0,0,0,1797501600000_i64,0,0,0,0,0,12,450]
        ],
        "tools": [["Read",600,1],["Bash",1100,1]],
        "cache_changes": [],
        "wake_ups": [["user","claude-opus-5-6",3,20680,10380,0,12]],
        "start_parts": [
            ["claude-opus-5-6","session_start","fixed_front","system",null,1,7300,14600,7300,0,0,0,36000],
            ["claude-opus-5-6","session_start","fixed_front","tool_full","Read",1,600,1200,600,0,0,0,36000],
            ["claude-opus-5-6","session_start","fixed_front","tool_full","Bash",1,1100,2200,1100,0,0,0,36000]
        ],
        "file_reads": [["src/a.rs","rs",2,900],[null,"py",1,40]]
    });
    let mut unit = json!({});
    for key in TABLES {
        unit[key] = table(rows[key].as_array().unwrap()).unwrap();
    }
    let names = name_positions(std::slice::from_mut(&mut unit));
    assert_eq!(names.len(), 16);
    assert!(unit
        .to_string()
        .contains(r#""wake_ups":[1,9,8,3,20680,10380,0,12]"#));
    let body = json!({"names": names, "units": [unit]});
    assert_eq!(decode(&body)["units"][0], rows);
}

#[test]
fn empty_single_and_nullable_columns() {
    assert_eq!(table::<Value>(&[]).unwrap(), json!([0]));
    assert_eq!(
        table(&[json!(["a", null, 2])]).unwrap(),
        json!([1, "a", null, 2])
    );
    let rows = [json!(["a", null, 2]), json!([null, null, 3])];
    assert_eq!(table(&rows).unwrap(), json!([2, ["a", null], null, [2, 3]]));
}

#[test]
fn malformed_rows_are_rejected() {
    assert!(table(&[json!([1]), json!([2, 3])]).is_err());
    for row in [
        json!(1),
        json!([[]]),
        json!([{}]),
        json!([true]),
        json!([false]),
    ] {
        assert!(table(&[row]).is_err());
    }
}

#[test]
fn names_are_shared_across_units_and_tables_in_first_use_order() {
    let mut units = [
        json!({"day":"today","tools":[1,"Read",1,1],"cache_changes":[1,"tools_changed",1,3,0]}),
        json!({"tools":[2,["Bash","Read"],1,1]}),
    ];
    assert_eq!(
        name_positions(&mut units),
        ["Read", "tools_changed", "Bash"]
    );
    assert_eq!(units[0]["day"], "today");
    assert_eq!(units[0]["tools"], json!([1, 0, 1, 1]));
    assert_eq!(units[0]["cache_changes"], json!([1, 1, 1, 3, 0]));
    assert_eq!(units[1]["tools"], json!([2, [2, 0], 1, 1]));
}

#[test]
fn first_piece_can_hold_only_day_tables_and_an_empty_row_table() {
    let base = json!({"rows":[], "piece":0});
    let mut first = base.clone();
    first["pieces"] = json!(2);
    first["tools"] = json!([1, "t".repeat(PIECE_BYTES - 100), 1, 1]);
    let rows = [json!(["x".repeat(100)])];
    let pieces = split(first, base.clone(), &rows).unwrap();
    assert_eq!(pieces.len(), 2);
    assert_eq!(json!(pieces[0])["rows"], json!([0]));
    assert_eq!(json!(pieces[1])["rows"], table(&rows).unwrap());
    assert!(split(base.clone(), base, &[json!(["x".repeat(PIECE_BYTES)])]).is_err());
}

#[test]
fn short_names_leave_room_for_positions_in_a_full_piece() {
    let base = json!({"piece":0,"rows":[]});
    let rows = [json!(["a"]), json!(["b"])];
    let mut first = json!({"piece":0,"pieces":3,"rows":table(&rows).unwrap(),"tools":[1,"",1,1]});
    let remaining = PIECE_BYTES - first.to_string().len();
    first["tools"][1] = json!("t".repeat(remaining));
    first["rows"] = json!([]);
    let pieces = split(first, base, &rows).unwrap();
    assert_eq!(pieces.len(), 2);
    assert_eq!(json!(pieces[0])["rows"], json!([1, "a"]));
    assert_eq!(json!(pieces[1])["rows"], json!([1, "b"]));
}
