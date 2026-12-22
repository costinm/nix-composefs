use axum::body::{to_bytes, Body};
use axum::http::HeaderMap;
use cfs_sig::sign::write_atomic_mode;
use fs_verity::{is_valid_sha256_hex, parse_sha256_digest};
use nix_composefs::build::{build_source_dir, BuildMode, BuildOptions};
use nix_composefs::gc::{gc, GcOptions};
use serde_json::Value;

use super::*;

const REF: &str = "devices/firmware.erofs";
const API: &str = "/v2/composefs/devices/firmware.erofs";

fn router(cas: &Path, cache: &Path) -> Router {
    fs::create_dir_all(cache.join("configs")).unwrap();
    fs::create_dir_all(cache.join("recipes")).unwrap();
    Router::new().fallback(pull).with_state(Arc::new(Registry {
        cas: cas.to_owned(),
        cache: cache.to_owned(),
        generation: Default::default(),
        manifest_work: Arc::new(Semaphore::new(4)),
        streams: Arc::new(Semaphore::new(4)),
    }))
}

async fn request(
    app: &Router,
    method: Method,
    path: &str,
    range: Option<&str>,
) -> (StatusCode, HeaderMap, Vec<u8>) {
    let mut request = Request::builder().uri(path).method(method);
    if let Some(range) = range {
        request = request.header(header::RANGE, range);
    }
    let response = app
        .clone()
        .oneshot(request.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let (parts, body) = response.into_parts();
    (
        parts.status,
        parts.headers,
        to_bytes(body, 1 << 20).await.unwrap().to_vec(),
    )
}

async fn manifest(app: &Router, reference: &str) -> (String, Value) {
    let (status, headers, bytes) = request(
        app,
        Method::GET,
        &format!("{API}/manifests/{reference}"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers[header::CONTENT_TYPE], MANIFEST);
    let digest = format!("sha256:{:x}", Sha256::digest(&bytes));
    assert_eq!(headers[DIGEST_HEADER], digest);
    (digest, serde_json::from_slice(&bytes).unwrap())
}

async fn blob(app: &Router, descriptor: &Value) -> Vec<u8> {
    let digest = descriptor["digest"].as_str().unwrap();
    let (status, headers, bytes) =
        request(app, Method::GET, &format!("{API}/blobs/{digest}"), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers[DIGEST_HEADER], digest);
    assert_eq!(format!("sha256:{:x}", Sha256::digest(&bytes)), digest);
    assert_eq!(bytes.len() as u64, descriptor["size"].as_u64().unwrap());
    bytes
}

fn unpack_layer(bytes: &[u8]) -> Vec<(PathBuf, Vec<u8>)> {
    tar::Archive::new(bytes)
        .entries()
        .unwrap()
        .map(|entry| {
            let mut entry = entry.unwrap();
            assert_eq!(entry.header().mtime().unwrap(), 0);
            assert_eq!(entry.header().uid().unwrap(), 0);
            assert_eq!(entry.header().mode().unwrap(), 0o444);
            let path = entry.path().unwrap().into_owned();
            let mut contents = Vec::new();
            use std::io::Read;
            entry.read_to_end(&mut contents).unwrap();
            (path, contents)
        })
        .collect()
}

#[test]
fn pull_reuses_layers_across_updates_gc_and_restart() {
    let tmp = tempfile::tempdir().unwrap();
    let source = tmp.path().join("source");
    let cache = tmp.path().join("cache");
    let opts = BuildOptions {
        store: "/nix/store".into(),
        cas: tmp.path().canonicalize().unwrap().join("cas"),
        image: REF.into(),
        threads: 1,
        mode: BuildMode::Copy,
        native_redirects: false,
        verify_existing: false,
        ..Default::default()
    };
    fs::create_dir(&source).unwrap();
    fs::write(source.join("keep"), vec![1; 4096]).unwrap();
    fs::write(source.join("replace"), vec![2; 4096]).unwrap();
    build_source_dir(&source, &opts).unwrap();

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let (original, initial, base_bytes) = runtime.block_on(async {
        let app = router(&opts.cas, &cache);
        let (original, initial) = manifest(&app, "latest").await;
        let base = &initial["layers"][0];
        let base_bytes = blob(&app, base).await;
        let contents = unpack_layer(&base_bytes);
        assert_eq!(contents.len(), 2);
        assert!(contents[0].0 < contents[1].0);
        assert!(contents.iter().all(|(path, _)| path.starts_with("objects")));
        assert_eq!(initial["layers"].as_array().unwrap().len(), 2);

        let digest = base["digest"].as_str().unwrap();
        let endpoint = format!("{API}/blobs/{digest}");
        let (status, headers, body) = request(&app, Method::HEAD, &endpoint, None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            headers[header::CONTENT_LENGTH],
            base_bytes.len().to_string()
        );
        assert!(body.is_empty());
        let (status, _, body) = request(&app, Method::GET, &endpoint, Some("bytes=0-15")).await;
        assert_eq!(status, StatusCode::PARTIAL_CONTENT);
        assert_eq!(body, base_bytes[..16]);
        let (status, _, body) =
            request(&app, Method::GET, &endpoint, Some("bytes=4550-5150")).await;
        assert_eq!(status, StatusCode::PARTIAL_CONTENT);
        assert_eq!(body, base_bytes[4550..=5150]);
        let (status, _, body) = request(&app, Method::GET, &endpoint, Some("bytes=-99999")).await;
        assert_eq!(status, StatusCode::PARTIAL_CONTENT);
        assert_eq!(body, base_bytes);
        for ignored in ["items=0-15", "bytes=20-10", "bytes=0-5,20-25", "bytes=x-y"] {
            let (status, _, body) = request(&app, Method::GET, &endpoint, Some(ignored)).await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(body, base_bytes);
        }
        let (status, headers, _) =
            request(&app, Method::GET, &endpoint, Some("bytes=99999-")).await;
        assert_eq!(status, StatusCode::RANGE_NOT_SATISFIABLE);
        assert_eq!(
            headers[header::CONTENT_RANGE],
            format!("bytes */{}", base_bytes.len())
        );
        assert!(!headers.contains_key(DIGEST_HEADER));
        assert!(!headers.contains_key(header::CONTENT_TYPE));
        let wrong_repo = format!("/v2/composefs/unrelated/blobs/{digest}");
        assert_eq!(
            request(&app, Method::GET, &wrong_repo, None).await.0,
            StatusCode::NOT_FOUND
        );
        (original, initial, base_bytes)
    });

    fs::write(source.join("replace"), vec![3; 4096]).unwrap();
    build_source_dir(&source, &opts).unwrap();
    let updated = runtime.block_on(async {
        // Recreate server state while keeping only its on-disk publication.
        let app = router(&opts.cas, &cache);
        let (_, updated) = manifest(&app, "latest").await;
        let layers = updated["layers"].as_array().unwrap();
        let base = &initial["layers"][0];
        assert_eq!(layers.len(), 3);
        assert_eq!(&layers[0], base);
        let added = unpack_layer(&blob(&app, &layers[1]).await);
        assert_eq!(added.len(), 1);
        assert_eq!(added[0].1, vec![3; 4096]);
        assert_eq!(
            unpack_layer(&blob(&app, &layers[2]).await),
            vec![(
                PathBuf::from("images/refs").join(REF),
                fs::read(opts.cas.join("images/refs").join(REF)).unwrap()
            )]
        );
        let config: Value = serde_json::from_slice(&blob(&app, &updated["config"]).await).unwrap();
        assert_eq!(config["architecture"], "unknown");
        assert_eq!(
            config["rootfs"]["diff_ids"],
            json!(layers
                .iter()
                .map(|layer| &layer["digest"])
                .collect::<Vec<_>>())
        );
        assert_eq!(manifest(&app, &original).await.1, initial);
        assert_eq!(blob(&app, base).await, base_bytes);
        updated
    });

    fs::remove_file(source.join("replace")).unwrap();
    build_source_dir(&source, &opts).unwrap();
    runtime.block_on(async {
        let app = router(&opts.cas, &cache);
        let (_, deleted) = manifest(&app, "latest").await;
        assert_eq!(deleted["layers"][0], updated["layers"][0]);
        assert_eq!(deleted["layers"].as_array().unwrap().len(), 2);

        let fresh = router(&opts.cas, &tmp.path().join("fresh-cache"));
        for tag in ["single", "sharded"] {
            assert_eq!(manifest(&app, tag).await, manifest(&fresh, tag).await);
        }
    });

    gc(&GcOptions {
        cas: opts.cas.clone(),
        dry_run: false,
    })
    .unwrap();
    runtime.block_on(async {
        let app = router(&opts.cas, &cache);
        let (_, current) = manifest(&app, "latest").await;
        let layers = current["layers"].as_array().unwrap();
        assert_eq!(layers.len(), 2);
        let packed = unpack_layer(&blob(&app, &layers[0]).await);
        assert_eq!(packed.len(), 1);
        assert_eq!(packed[0].1, vec![1; 4096]);
        for endpoint in [
            format!("{API}/manifests/{original}"),
            format!(
                "{API}/blobs/{}",
                initial["layers"][0]["digest"].as_str().unwrap()
            ),
        ] {
            assert_eq!(
                request(&app, Method::GET, &endpoint, None).await.0,
                StatusCode::NOT_FOUND
            );
        }
        assert!(!cache.join("blobs").exists());
    });
}

#[test]
fn historical_tags_consolidate_changes_against_the_selected_manifest() {
    let tmp = tempfile::tempdir().unwrap();
    let source = tmp.path().join("source");
    let cache = tmp.path().join("cache");
    let opts = BuildOptions {
        store: "/nix/store".into(),
        cas: tmp.path().canonicalize().unwrap().join("cas"),
        image: REF.into(),
        threads: 1,
        mode: BuildMode::Copy,
        native_redirects: false,
        verify_existing: false,
        ..Default::default()
    };
    fs::create_dir(&source).unwrap();
    fs::write(source.join("keep"), vec![1; 4096]).unwrap();
    fs::write(source.join("remove"), vec![2; 4096]).unwrap();
    build_source_dir(&source, &opts).unwrap();

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let (initial_digest, initial, single_digest, single) = runtime.block_on(async {
        let app = router(&opts.cas, &cache);
        let (digest, initial) = manifest(&app, "latest").await;
        let (single_digest, single) = manifest(&app, "single").await;
        let from_single = format!("from-{}", parse_sha256_digest(&single_digest).unwrap());
        assert_eq!(
            manifest(&app, &from_single).await,
            (single_digest.clone(), single.clone())
        );
        (digest, initial, single_digest, single)
    });

    fs::remove_file(source.join("remove")).unwrap();
    fs::write(source.join("added-first"), vec![3; 4096]).unwrap();
    build_source_dir(&source, &opts).unwrap();
    let middle_digest = runtime.block_on(async {
        let app = router(&opts.cas, &cache);
        manifest(&app, "latest").await.0
    });
    fs::write(source.join("added-second"), vec![4; 4096]).unwrap();
    build_source_dir(&source, &opts).unwrap();

    let history_path = fs::read_dir(cache.join("repos"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path()
        .join("releases.json");
    let mut history: Vec<Value> =
        serde_json::from_slice(&fs::read(&history_path).unwrap()).unwrap();
    assert_eq!(history.len(), 3);
    let cutoff = time::macros::datetime!(2020-01-01 00:00 UTC).unix_timestamp();
    for entry in &mut history {
        assert!(is_valid_sha256_hex(entry["erofs_fsverity"].as_str().unwrap()));
        entry["published_at"] = match entry["manifest"].as_str().unwrap() {
            digest if digest == initial_digest => json!(cutoff - 2),
            digest if digest == single_digest => json!(cutoff - 1),
            digest if digest == middle_digest => json!(cutoff),
            _ => panic!("unexpected release"),
        };
    }
    write_atomic_mode(&history_path, &serde_json::to_vec(&history).unwrap(), 0o644).unwrap();

    runtime.block_on(async {
        let app = router(&opts.cas, &cache);
        let (latest_digest, latest) = manifest(&app, "latest").await;
        assert_eq!(latest["layers"].as_array().unwrap().len(), 4);

        let from = format!("from-{}", parse_sha256_digest(&initial_digest).unwrap());
        let (digest, by_digest) = manifest(&app, &from).await;
        assert_eq!(
            manifest(&app, "since-2020-01-01").await,
            (digest, by_digest.clone())
        );
        let layers = by_digest["layers"].as_array().unwrap();
        assert_eq!(layers.len(), 3);
        assert_eq!(layers[0], initial["layers"][0]);
        assert_eq!(layers[2], latest["layers"][3]);
        let mut added = unpack_layer(&blob(&app, &layers[1]).await)
            .into_iter()
            .map(|(_, data)| data)
            .collect::<Vec<_>>();
        added.sort();
        assert_eq!(added, [vec![3; 4096], vec![4; 4096]]);

        let from_single = format!("from-{}", parse_sha256_digest(&single_digest).unwrap());
        let (_, mixed) = manifest(&app, &from_single).await;
        assert_eq!(mixed["layers"].as_array().unwrap().len(), 3);
        assert_eq!(mixed["layers"][0], single["layers"][0]);
        assert_eq!(mixed["layers"][1], layers[1]);
        assert_eq!(mixed["layers"][2], layers[2]);

        let from_current = format!("from-{}", parse_sha256_digest(&latest_digest).unwrap());
        assert_eq!(manifest(&app, &from_current).await.0, latest_digest);

        for tag in [
            "since-2019-12-30".to_owned(),
            "since-2020-02-30".to_owned(),
            format!("from-{}", "0".repeat(64)),
        ] {
            let (status, _, body) =
                request(&app, Method::GET, &format!("{API}/manifests/{tag}"), None).await;
            assert_eq!(status, StatusCode::NOT_FOUND);
            let body: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(body["errors"][0]["code"], "MANIFEST_UNKNOWN");
        }
    });
    let history: Vec<Value> = serde_json::from_slice(&fs::read(&history_path).unwrap()).unwrap();
    assert_eq!(history.len(), 7);

    gc(&GcOptions {
        cas: opts.cas.clone(),
        dry_run: false,
    })
    .unwrap();
    runtime.block_on(async {
        let app = router(&opts.cas, &cache);
        let (_, updated) = manifest(&app, "since-2020-01-01").await;
        let layers = updated["layers"].as_array().unwrap();
        assert_eq!(layers.len(), 2);
        let mut live_objects = unpack_layer(&blob(&app, &layers[0]).await)
            .into_iter()
            .map(|(_, data)| data)
            .collect::<Vec<_>>();
        live_objects.sort();
        assert_eq!(live_objects, [vec![1; 4096], vec![3; 4096], vec![4; 4096]]);

        // The middle EROFS is gone too, but its object-only delta survives:
        // the registry still knows its exact membership from the recipe.
        let from_middle = format!("from-{}", parse_sha256_digest(&middle_digest).unwrap());
        let (_, updated) = manifest(&app, &from_middle).await;
        let layers = updated["layers"].as_array().unwrap();
        assert_eq!(layers.len(), 3);
        let survivors = unpack_layer(&blob(&app, &layers[0]).await);
        assert_eq!(survivors.len(), 1);
        assert_eq!(survivors[0].1, vec![3; 4096]);
        let mut replacement = unpack_layer(&blob(&app, &layers[1]).await)
            .into_iter()
            .map(|(_, data)| data)
            .collect::<Vec<_>>();
        replacement.sort();
        assert_eq!(replacement, [vec![1; 4096], vec![4; 4096]]);
    });
}

#[test]
fn unservable_refs_and_objects_do_not_publish_broken_manifests() {
    let tmp = tempfile::tempdir().unwrap();
    let source = tmp.path().join("source");
    let cache = tmp.path().join("cache");
    let opts = BuildOptions {
        store: "/nix/store".into(),
        cas: tmp.path().canonicalize().unwrap().join("cas"),
        image: REF.into(),
        threads: 1,
        mode: BuildMode::Copy,
        native_redirects: false,
        verify_existing: false,
        ..Default::default()
    };
    fs::create_dir(&source).unwrap();
    fs::write(source.join("object"), vec![1; 4096]).unwrap();
    build_source_dir(&source, &opts).unwrap();
    let image = opts.cas.join("images/refs").join(REF);
    let link = fs::read_link(&image).unwrap();
    let bytes = fs::read(&image).unwrap();
    fs::remove_file(&image).unwrap();
    fs::write(&image, &bytes).unwrap();
    for suffix in ["sig", "db.sig"] {
        fs::write(
            image.with_file_name(format!("firmware.erofs.{suffix}")),
            b"sidecar",
        )
        .unwrap();
    }

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let app = router(&opts.cas, &cache);
        for invalid in [
            "devices",
            "devices/firmware.erofs/extra",
            "devices/firmware.erofs.sig",
            "devices/firmware.erofs.db.sig",
            "does-not-exist",
            "nested/missing.cfs",
        ] {
            let (status, _, body) = request(
                &app,
                Method::GET,
                &format!("/v2/composefs/{invalid}/manifests/latest"),
                None,
            )
            .await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{invalid}");
            let body: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(body["errors"][0]["code"], "MANIFEST_UNKNOWN");
        }
        let (status, _, body) = request(
            &app,
            Method::GET,
            "/v2/cfs/unauth-bogus/manifests/latest",
            None,
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let body: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["errors"][0]["code"], "MANIFEST_UNKNOWN");

        for tag in [format!("from-{}", "0".repeat(64)), "since-2020-01-01".to_owned()] {
            let (status, _, body) =
                request(&app, Method::GET, &format!("{API}/manifests/{tag}"), None).await;
            assert_eq!(status, StatusCode::NOT_FOUND);
            let body: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(body["errors"][0]["code"], "MANIFEST_UNKNOWN");
        }
        assert!(
            !cache.join("repos").exists(),
            "invalid or unservable refs must not create cache/repos directories"
        );

        let (digest, initial) = manifest(&app, "latest").await;
        assert_eq!(fs::read_dir(cache.join("repos")).unwrap().count(), 1);
        let erofs = &initial["layers"][1];
        let endpoint = format!("{API}/blobs/{}", erofs["digest"].as_str().unwrap());
        fs::remove_file(&image).unwrap();
        rustix::fs::mkfifoat(rustix::fs::CWD, &image, rustix::fs::Mode::RUSR).unwrap();
        assert_eq!(
            request(&app, Method::GET, &endpoint, None).await.0,
            StatusCode::NOT_FOUND
        );
        fs::remove_file(&image).unwrap();
        std::os::unix::fs::symlink(&link, &image).unwrap();
        assert_eq!(
            request(&app, Method::GET, &endpoint, None).await.0,
            StatusCode::NOT_FOUND
        );
        assert_eq!(manifest(&app, "latest").await.0, digest);
        assert_eq!(unpack_layer(&blob(&app, erofs).await)[0].1, bytes);

        let object = &initial["layers"][0];
        let object_path = opts.cas.join(&unpack_layer(&blob(&app, object).await)[0].0);
        let endpoint = format!("{API}/blobs/{}", object["digest"].as_str().unwrap());
        // Same-length corruption passes the availability check but must not
        // produce a successful complete HTTP body.
        fs::remove_file(&object_path).unwrap();
        fs::write(&object_path, vec![2; 4096]).unwrap();
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(&endpoint)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert!(to_bytes(response.into_body(), 1 << 20).await.is_err());

        let history_path = fs::read_dir(cache.join("repos"))
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path()
            .join("releases.json");
        let history = fs::read(&history_path).unwrap();
        for contents in [Some(vec![2; 4097]), None] {
            fs::remove_file(&object_path).unwrap();
            if let Some(contents) = contents {
                fs::write(&object_path, contents).unwrap();
            }
            assert_eq!(
                request(&app, Method::GET, &endpoint, None).await.0,
                StatusCode::NOT_FOUND
            );
            assert_eq!(
                request(&app, Method::GET, &format!("{API}/manifests/latest"), None)
                    .await
                    .0,
                StatusCode::INTERNAL_SERVER_ERROR
            );
            assert_eq!(fs::read(&history_path).unwrap(), history);
        }
    });
}

#[test]
fn chained_historical_pulls_repack_and_cache_pruning_keeps_current_manifests() {
    let tmp = tempfile::tempdir().unwrap();
    let source = tmp.path().join("source");
    let cache = tmp.path().join("cache");
    let opts = BuildOptions {
        store: "/nix/store".into(),
        cas: tmp.path().canonicalize().unwrap().join("cas"),
        image: REF.into(),
        threads: 1,
        mode: BuildMode::Copy,
        native_redirects: false,
        verify_existing: false,
        ..Default::default()
    };
    fs::create_dir(&source).unwrap();
    fs::write(source.join("object-0"), vec![0; 128]).unwrap();
    build_source_dir(&source, &opts).unwrap();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let app = router(&opts.cas, &cache);
    let (latest, _) = runtime.block_on(manifest(&app, "latest"));
    let mut previous = latest.clone();
    let mut old = String::new();
    for index in 1..=99 {
        fs::write(source.join(format!("object-{index}")), vec![index; 128]).unwrap();
        build_source_dir(&source, &opts).unwrap();
        let tag = format!("from-{}", parse_sha256_digest(&previous).unwrap());
        let (digest, current) = runtime.block_on(manifest(&app, &tag));
        if index == 1 {
            old = digest.clone();
        }
        let layers = current["layers"].as_array().unwrap();
        if index == 99 {
            assert_eq!(layers.len(), 2);
            assert_eq!(
                unpack_layer(&runtime.block_on(blob(&app, &layers[0]))).len(),
                100
            );
        } else {
            assert_eq!(layers.len(), index as usize + 2);
        }
        previous = digest;
    }
    drop(app);
    assert_eq!(prune::run(&cache, 1).unwrap(), 98);
    let app = router(&opts.cas, &cache);
    runtime.block_on(async {
        assert_eq!(manifest(&app, &latest).await.0, latest);
        assert_eq!(manifest(&app, &previous).await.0, previous);
        assert_eq!(
            request(&app, Method::GET, &format!("{API}/manifests/{old}"), None)
                .await
                .0,
            StatusCode::NOT_FOUND
        );
    });
}
