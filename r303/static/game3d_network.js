/* R303 OS // v3.2 | Real WebGL Three.js 3D Game-Style Unified Network & Pathway Explorer */
(function () {
  'use strict';

  const HORIZON_GRID_Y = -135.0;
  const DEFAULT_YAW = -0.22;
  const DEFAULT_PITCH = 0.24;
  const DEFAULT_ORBIT_DIST = 470.0;

  // Expose live inspection hooks for E2E & developer telemetry
  window.__THREE_RENDERER_ACTIVE__ = false;
  window.__GRAPH_3D_STATE__ = {
    rendererActive: false,
    hopDepth: 2,
    fullscreen: false,
    highlightedNodes: 0,
    highlightedEdges: 0,
    activeRoutePath: [],
    cameraPosition: { x: 0, y: 0, z: 0 },
    cameraTarget: { x: 0, y: 0, z: 0 },
  };

  let graphData = { nodes: [], links: [], clusters: [], featured_routes: [], summary: {} };
  let nodeById = new Map();
  let adjList = new Map(); // id -> Array<{ neighborId, linkIdx, link }>

  // Three.js core instances
  let renderer = null;
  let scene = null;
  let camera = null;
  let clock = null;
  let raycaster = null;
  let animStarted = false;
  let rafId = null;
  let loopRunning = false;
  let boundWindowHandlers = null;

  // Scene subgroups
  let worldGroup = null;
  let nodesGroup = null;
  let staticCurvesGroup = null;
  let activeTubesGroup = null;
  let pulsesPoints = null;
  let dustPoints = null;
  let reticleGroup = null;
  let reticleOuterRing = null;
  let reticleInnerRing = null;
  let selectedPointLight = null;

  // Pickable meshes & cached visual records
  let pickableMeshes = [];
  let nodeRecords = new Map(); // nodeId -> { node, mesh, mat, auraSprite, auraMat, baseColor }
  let linkRecords = []; // { idx, link, src, dst, curve, lineMesh, lineMat, trunkTube, trunkMat, baseColor }
  let pulseItems = []; // { linkIdx, t, speed, baseSize, r, g, b }
  let pulsePosArray = null;
  let pulseColArray = null;
  let pulseSizeArray = null;

  // Shared procedural textures & geometries
  let radialGlowTex = null;
  let pulseDotTex = null;

  // Camera & Game Flight Controls state
  let cameraPos = null;
  let orbitPivot = null;
  let orbitDist = DEFAULT_ORBIT_DIST;
  window.camYaw = DEFAULT_YAW;
  window.camPitch = DEFAULT_PITCH;
  let flyVelocity = null;
  let activeTween = null; // { startPos, endPos, startPivot, endPivot, startYaw, endYaw, startPitch, endPitch, startDist, endDist, t0, dur }
  const keysDown = new Set();

  // Pointer interaction state
  let isPointerDragging = false;
  let pointerButton = 0;
  let pointerMoved = false;
  let pointerDownX = 0;
  let pointerDownY = 0;
  let lastPointerX = 0;
  let lastPointerY = 0;
  let lastRaycastTs = 0;

  // Selection, Multi-Hop Illumination & Route Tracing state
  let selectedClusterId = '';
  let selectedNodeId = '';
  let hoveredNodeId = '';
  let hopDepth = 2; // 1 | 2 | 99 (Full Connected Component)
  let graphAutoRotate = false;
  let graphTypeFilter = 'ALL';
  let activeRoute = null; // { fromId, toId, nodeIds: [], linkIndices: [], steps: [] }
  let highlightedNodeIds = new Set();
  let highlightedHopMap = new Map(); // nodeId -> hop integer
  let highlightedLinkIndices = new Set();
  let demoRouteCursor = 0;
  let isFullscreen3D = false;

  // DOM HUD label pool
  let hudLabelsPool = [];

  // Realtime live-discovery growth animator (fed by /ws/live new_nodes frames)
  let liveGrowth = []; // { rec, linkRec, t0, dur, baseRadius, baseOpacity, baseAuraOpacity, baseLineOpacity }
  let liveNodeSeq = 0;
  window.__LIVE_GRAPH_STATE__ = { applied: 0, duplicate: 0, failed: 0, lastApplyAt: 0 };

  function escHtml(s) {
    // Escape backslashes and line breaks FIRST, and map `'` to the JS-inert escape
    // `\u0027`, NOT `&#39;`: browsers entity-decode attribute values BEFORE the JS
    // parser runs, so raw `\` or `&#39;` in `onclick="fn('...')"` can break out of
    // the string literal (stored XSS via hostile scraped titles/URLs).
    return String(s ?? '')
      .replace(/\\/g, '\\\\')
      .replace(/\r/g, '\\r')
      .replace(/\n/g, '\\n')
      .replace(/[&<>"']/g, function (c) {
        return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '\\u0027' }[c];
      });
  }

  function hexToRgb01(hex) {
    const c = new THREE.Color(hex || '#10B981');
    return { r: c.r, g: c.g, b: c.b };
  }

  function createRadialGlowTexture(innerStop, midStop) {
    const size = 128;
    const cvs = document.createElement('canvas');
    cvs.width = size;
    cvs.height = size;
    const ctx = cvs.getContext('2d');
    const g = ctx.createRadialGradient(size / 2, size / 2, 0, size / 2, size / 2, size / 2);
    g.addColorStop(0.0, innerStop || 'rgba(255,255,255,1.0)');
    g.addColorStop(0.24, midStop || 'rgba(255,255,255,0.62)');
    g.addColorStop(0.58, 'rgba(255,255,255,0.14)');
    g.addColorStop(1.0, 'rgba(255,255,255,0.0)');
    ctx.fillStyle = g;
    ctx.fillRect(0, 0, size, size);
    const tex = new THREE.CanvasTexture(cvs);
    tex.colorSpace = THREE.SRGBColorSpace;
    return tex;
  }

  /* Custom 3D Lit Volumetric Sphere + Fresnel Rim Shader (EVE Star Map x Watch Dogs Look) */
  function createVolumetricSphereMaterial(hexColor, tierLevel) {
    const baseCol = new THREE.Color(hexColor || '#10B981');
    const isBackbone = tierLevel === 0;
    const isHub = tierLevel === 1;

    // Darker analytical inner core for Backbone & Hub energy spheres, rich 3D shaded core for Target Sites
    const coreTint = baseCol.clone().multiplyScalar(isBackbone ? 0.22 : isHub ? 0.38 : 0.62);
    const rimTint = baseCol.clone().lerp(new THREE.Color('#ffffff'), isBackbone ? 0.42 : isHub ? 0.28 : 0.18);

    return new THREE.ShaderMaterial({
      uniforms: {
        uCoreColor: { value: coreTint },
        uBaseColor: { value: baseCol },
        uRimColor: { value: rimTint },
        uOpacity: { value: isBackbone ? 0.92 : 1.0 },
        uDimFactor: { value: 1.0 },
        uFresnelPower: { value: isBackbone ? 1.85 : isHub ? 2.25 : 2.7 },
        uRimBoost: { value: isBackbone ? 1.65 : isHub ? 1.30 : 0.88 },
        uLightDir: { value: new THREE.Vector3(-0.52, 0.72, 0.46).normalize() },
      },
      vertexShader: [
        'varying vec3 vWorldNormal;',
        'varying vec3 vViewDir;',
        'void main() {',
        '  vec4 worldPos = modelMatrix * vec4(position, 1.0);',
        '  vWorldNormal = normalize(mat3(modelMatrix) * normal);',
        '  vViewDir = normalize(cameraPosition - worldPos.xyz);',
        '  gl_Position = projectionMatrix * viewMatrix * worldPos;',
        '}',
      ].join('\n'),
      fragmentShader: [
        'uniform vec3 uCoreColor;',
        'uniform vec3 uBaseColor;',
        'uniform vec3 uRimColor;',
        'uniform float uOpacity;',
        'uniform float uDimFactor;',
        'uniform float uFresnelPower;',
        'uniform float uRimBoost;',
        'uniform vec3 uLightDir;',
        'varying vec3 vWorldNormal;',
        'varying vec3 vViewDir;',
        'void main() {',
        '  vec3 N = normalize(vWorldNormal);',
        '  vec3 V = normalize(vViewDir);',
        '  float ndotl = max(dot(N, uLightDir), 0.0);',
        '  float wrapDiff = 0.28 + 0.72 * ndotl;',
        '  vec3 H = normalize(uLightDir + V);',
        '  float spec = pow(max(dot(N, H), 0.0), 42.0) * 0.52;',
        '  float fresnel = pow(1.0 - clamp(dot(N, V), 0.0, 1.0), uFresnelPower);',
        '  vec3 litBody = mix(uCoreColor, uBaseColor, wrapDiff) + vec3(spec);',
        '  vec3 col = litBody + uRimColor * fresnel * uRimBoost;',
        '  col *= mix(0.22, 1.0, uDimFactor);',
        '  float alpha = uOpacity * uDimFactor;',
        '  gl_FragColor = vec4(col, alpha);',
        '}',
      ].join('\n'),
      transparent: true,
      depthWrite: true,
    });
  }

  /* Directional Glow Pulse Points Shader */
  function createPulsePointsMaterial() {
    return new THREE.ShaderMaterial({
      uniforms: {
        uTex: { value: pulseDotTex },
        uPixelRatio: { value: Math.min(window.devicePixelRatio || 1, 2.0) },
      },
      vertexShader: [
        'attribute float aSize;',
        'attribute vec3 aColor;',
        'attribute float aAlpha;',
        'varying vec3 vColor;',
        'varying float vAlpha;',
        'uniform float uPixelRatio;',
        'void main() {',
        '  vColor = aColor;',
        '  vAlpha = aAlpha;',
        '  vec4 mvPos = modelViewMatrix * vec4(position, 1.0);',
        '  float dist = max(40.0, -mvPos.z);',
        '  gl_PointSize = clamp(aSize * uPixelRatio * (340.0 / dist), 2.0, 34.0);',
        '  gl_Position = projectionMatrix * mvPos;',
        '}',
      ].join('\n'),
      fragmentShader: [
        'uniform sampler2D uTex;',
        'varying vec3 vColor;',
        'varying float vAlpha;',
        'void main() {',
        '  if (vAlpha <= 0.01) discard;',
        '  vec4 tex = texture2D(uTex, gl_PointCoord);',
        '  gl_FragColor = vec4(vColor * 1.35, tex.a * vAlpha);',
        '}',
      ].join('\n'),
      transparent: true,
      depthWrite: false,
      blending: THREE.AdditiveBlending,
    });
  }

  function syncCameraOrientationFromAngles() {
    if (!camera || !cameraPos || !orbitPivot) return;
    const cp = Math.cos(window.camPitch);
    const sp = Math.sin(window.camPitch);
    const sy = Math.sin(window.camYaw);
    const cy = Math.cos(window.camYaw);
    // Forward direction from cameraPos toward orbitPivot
    const fx = sy * cp;
    const fy = -sp;
    const fz = -cy * cp;
    camera.position.copy(cameraPos);
    orbitPivot.set(
      cameraPos.x + fx * orbitDist,
      cameraPos.y + fy * orbitDist,
      cameraPos.z + fz * orbitDist
    );
    camera.lookAt(orbitPivot);
    window.__GRAPH_3D_STATE__.cameraPosition = {
      x: Math.round(camera.position.x * 100) / 100,
      y: Math.round(camera.position.y * 100) / 100,
      z: Math.round(camera.position.z * 100) / 100,
    };
    window.__GRAPH_3D_STATE__.cameraTarget = {
      x: Math.round(orbitPivot.x * 100) / 100,
      y: Math.round(orbitPivot.y * 100) / 100,
      z: Math.round(orbitPivot.z * 100) / 100,
    };
  }

  function placeCameraOrbitingPivot(pivotVec, yaw, pitch, dist) {
    window.camYaw = yaw;
    window.camPitch = Math.max(-1.35, Math.min(1.35, pitch));
    orbitDist = Math.max(36.0, Math.min(1250.0, dist));
    orbitPivot.copy(pivotVec);
    const cp = Math.cos(window.camPitch);
    const sp = Math.sin(window.camPitch);
    const sy = Math.sin(window.camYaw);
    const cy = Math.cos(window.camYaw);
    const fx = sy * cp;
    const fy = -sp;
    const fz = -cy * cp;
    cameraPos.set(
      orbitPivot.x - fx * orbitDist,
      orbitPivot.y - fy * orbitDist,
      orbitPivot.z - fz * orbitDist
    );
    camera.position.copy(cameraPos);
    camera.lookAt(orbitPivot);
    syncCameraOrientationFromAngles();
  }

  function startCameraGlide(targetPivot, targetDist, targetYaw, targetPitch, durationMs) {
    const yawGoal = targetYaw !== undefined && targetYaw !== null ? targetYaw : window.camYaw;
    const pitchGoal = targetPitch !== undefined && targetPitch !== null ? targetPitch : window.camPitch;
    const distGoal = Math.max(42.0, Math.min(1150.0, targetDist));
    const cp = Math.cos(pitchGoal);
    const sp = Math.sin(pitchGoal);
    const fx = Math.sin(yawGoal) * cp;
    const fy = -sp;
    const fz = -Math.cos(yawGoal) * cp;
    const endPos = new THREE.Vector3(
      targetPivot.x - fx * distGoal,
      targetPivot.y - fy * distGoal,
      targetPivot.z - fz * distGoal
    );
    activeTween = {
      startPos: cameraPos.clone(),
      endPos: endPos,
      startPivot: orbitPivot.clone(),
      endPivot: targetPivot.clone(),
      startYaw: window.camYaw,
      endYaw: yawGoal,
      startPitch: window.camPitch,
      endPitch: pitchGoal,
      startDist: orbitDist,
      endDist: distGoal,
      t0: performance.now(),
      dur: durationMs || 650,
    };
  }

  function initThreeEngine() {
    if (renderer) return true;
    if (typeof THREE === 'undefined') return false;
    const canvas = document.getElementById('syndicate-canvas');
    if (!canvas) return false;

    const wrap = canvas.parentElement;
    const rect = wrap ? wrap.getBoundingClientRect() : { width: 920, height: 580 };
    const w = Math.max(300, Math.floor(rect.width || 920));
    const h = Math.max(260, Math.floor(rect.height || 580));

    renderer = new THREE.WebGLRenderer({
      canvas: canvas,
      antialias: true,
      alpha: false,
      powerPreference: 'high-performance',
      preserveDrawingBuffer: true,
    });
    renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2.0));
    renderer.setSize(w, h, false);
    renderer.toneMapping = THREE.ACESFilmicToneMapping;
    renderer.toneMappingExposure = 1.12;
    renderer.outputColorSpace = THREE.SRGBColorSpace;
    renderer.setClearColor(0x06090e, 1.0);

    const gl = renderer.getContext();
    window.__THREE_RENDERER_ACTIVE__ = Boolean(gl);
    window.__GRAPH_3D_STATE__.rendererActive = Boolean(gl);

    scene = new THREE.Scene();
    scene.background = new THREE.Color(0x06090e);
    scene.fog = new THREE.FogExp2(0x06090e, 0.00092);

    camera = new THREE.PerspectiveCamera(50, w / h, 4.0, 2600.0);
    cameraPos = new THREE.Vector3(96, 118, 458);
    orbitPivot = new THREE.Vector3(0, 8, 0);
    flyVelocity = new THREE.Vector3(0, 0, 0);
    placeCameraOrbitingPivot(new THREE.Vector3(0, 8, 10), DEFAULT_YAW, DEFAULT_PITCH, DEFAULT_ORBIT_DIST);

    clock = new THREE.Clock();
    raycaster = new THREE.Raycaster();

    radialGlowTex = createRadialGlowTexture('rgba(255,255,255,0.95)', 'rgba(255,255,255,0.42)');
    pulseDotTex = createRadialGlowTexture('rgba(255,255,255,1.0)', 'rgba(255,255,255,0.72)');

    // Crisp analytical 3D lighting
    scene.add(new THREE.AmbientLight(0x94a3b8, 0.58));
    scene.add(new THREE.HemisphereLight(0xdbeafe, 0x05080f, 0.68));

    const keyLight = new THREE.DirectionalLight(0xe0f2fe, 1.55);
    keyLight.position.set(-190, 280, 240);
    scene.add(keyLight);

    const rimLight = new THREE.DirectionalLight(0x38bdf8, 0.62);
    rimLight.position.set(240, 95, -230);
    scene.add(rimLight);

    selectedPointLight = new THREE.PointLight(0x22d3ee, 0.0, 140, 1.6);
    scene.add(selectedPointLight);

    // Perspective Horizon Grid at y = -135
    const horizonGroup = new THREE.Group();
    const majorGrid = new THREE.GridHelper(1760, 22, 0x1e3a52, 0x132233);
    majorGrid.position.y = HORIZON_GRID_Y;
    if (Array.isArray(majorGrid.material)) {
      majorGrid.material.forEach(function (m) { m.transparent = true; m.opacity = 0.52; });
    } else {
      majorGrid.material.transparent = true;
      majorGrid.material.opacity = 0.52;
    }
    const fineGrid = new THREE.GridHelper(1760, 88, 0x102030, 0x0c1622);
    fineGrid.position.y = HORIZON_GRID_Y - 0.15;
    if (Array.isArray(fineGrid.material)) {
      fineGrid.material.forEach(function (m) { m.transparent = true; m.opacity = 0.34; });
    } else {
      fineGrid.material.transparent = true;
      fineGrid.material.opacity = 0.34;
    }
    horizonGroup.add(majorGrid);
    horizonGroup.add(fineGrid);
    scene.add(horizonGroup);

    // Subtle 3D atmospheric dust motes for flight motion parallax
    const dustCount = 280;
    const dustPos = new Float32Array(dustCount * 3);
    for (let i = 0; i < dustCount; i++) {
      const s1 = Math.sin(i * 12.9898) * 43758.5453;
      const s2 = Math.sin(i * 78.233 + 1.7) * 29432.1234;
      const s3 = Math.sin(i * 39.425 + 4.1) * 19283.6543;
      dustPos[i * 3] = ((s1 - Math.floor(s1)) - 0.5) * 1180;
      dustPos[i * 3 + 1] = -122 + (s2 - Math.floor(s2)) * 310;
      dustPos[i * 3 + 2] = ((s3 - Math.floor(s3)) - 0.5) * 960;
    }
    const dustGeo = new THREE.BufferGeometry();
    dustGeo.setAttribute('position', new THREE.BufferAttribute(dustPos, 3));
    const dustMat = new THREE.PointsMaterial({
      color: 0x64748b,
      size: 1.9,
      map: radialGlowTex,
      transparent: true,
      opacity: 0.28,
      depthWrite: false,
      blending: THREE.AdditiveBlending,
    });
    dustPoints = new THREE.Points(dustGeo, dustMat);
    scene.add(dustPoints);

    // World containers
    worldGroup = new THREE.Group();
    staticCurvesGroup = new THREE.Group();
    activeTubesGroup = new THREE.Group();
    nodesGroup = new THREE.Group();
    worldGroup.add(staticCurvesGroup);
    worldGroup.add(activeTubesGroup);
    worldGroup.add(nodesGroup);
    scene.add(worldGroup);

    // 3D Tactical Rotating Targeting Reticle (Ring + 4 Cardinal Crosshair Ticks)
    reticleGroup = new THREE.Group();
    reticleGroup.visible = false;
    const rMatOuter = new THREE.MeshBasicMaterial({
      color: 0x22d3ee,
      transparent: true,
      opacity: 0.92,
      side: THREE.DoubleSide,
      depthTest: false,
      blending: THREE.AdditiveBlending,
    });
    const rMatInner = new THREE.MeshBasicMaterial({
      color: 0x10b981,
      transparent: true,
      opacity: 0.78,
      side: THREE.DoubleSide,
      depthTest: false,
      blending: THREE.AdditiveBlending,
    });
    reticleOuterRing = new THREE.Group();
    const mainRing = new THREE.Mesh(new THREE.RingGeometry(1.36, 1.48, 48), rMatOuter);
    reticleOuterRing.add(mainRing);
    const tickGeo = new THREE.PlaneGeometry(0.11, 0.44);
    for (let k = 0; k < 4; k++) {
      const tick = new THREE.Mesh(tickGeo, rMatOuter);
      const ang = (k * Math.PI) / 2;
      tick.position.set(Math.cos(ang) * 1.66, Math.sin(ang) * 1.66, 0);
      tick.rotation.z = ang - Math.PI / 2;
      reticleOuterRing.add(tick);
    }
    reticleInnerRing = new THREE.Group();
    for (let seg = 0; seg < 3; seg++) {
      const arc = new THREE.Mesh(
        new THREE.RingGeometry(1.10, 1.18, 20, 1, seg * ((Math.PI * 2) / 3), Math.PI * 0.42),
        rMatInner
      );
      reticleInnerRing.add(arc);
    }
    reticleGroup.add(reticleOuterRing);
    reticleGroup.add(reticleInnerRing);
    reticleGroup.renderOrder = 30;
    scene.add(reticleGroup);

    bindViewportEvents(canvas);
    window.addEventListener('resize', resizeThreeViewport);
    window.addEventListener('beforeunload', disposeThreeEngine);

    if (!animStarted) {
      animStarted = true;
    }
    resumeGraphLoop();
    return true;
  }

  function resumeGraphLoop() {
    if (!renderer || !scene || !camera) return;
    if (document.hidden) return;
    if (typeof currentView !== 'undefined' && currentView !== 'clusters') return;
    if (loopRunning) return;
    loopRunning = true;
    if (clock) clock.getDelta();
    rafId = requestAnimationFrame(animateThreeLoop);
  }

  function disposeThreeEngine() {
    if (rafId !== null) {
      cancelAnimationFrame(rafId);
      rafId = null;
    }
    loopRunning = false;
    animStarted = false;

    window.removeEventListener('resize', resizeThreeViewport);
    window.removeEventListener('beforeunload', disposeThreeEngine);
    if (boundWindowHandlers) {
      window.removeEventListener('pointerup', boundWindowHandlers.onPointerUp);
      window.removeEventListener('pointermove', boundWindowHandlers.onPointerMove);
      window.removeEventListener('keydown', boundWindowHandlers.onKeyDown);
      window.removeEventListener('keyup', boundWindowHandlers.onKeyUp);
      window.removeEventListener('blur', boundWindowHandlers.onWindowBlur);
      document.removeEventListener('visibilitychange', boundWindowHandlers.onVisibilityChange);
      boundWindowHandlers = null;
    }

    disposeGroupChildren(nodesGroup);
    disposeGroupChildren(staticCurvesGroup);
    disposeGroupChildren(activeTubesGroup);
    disposeGroupChildren(reticleGroup);
    if (pulsesPoints) {
      if (worldGroup) worldGroup.remove(pulsesPoints);
      if (pulsesPoints.geometry) pulsesPoints.geometry.dispose();
      if (pulsesPoints.material) pulsesPoints.material.dispose();
      pulsesPoints = null;
    }
    if (dustPoints) {
      if (scene) scene.remove(dustPoints);
      if (dustPoints.geometry) dustPoints.geometry.dispose();
      if (dustPoints.material) dustPoints.material.dispose();
      dustPoints = null;
    }
    _liveGeo1 = null;
    _liveGeo2 = null;
    liveGrowth = [];
    if (radialGlowTex) { radialGlowTex.dispose(); radialGlowTex = null; }
    if (pulseDotTex) { pulseDotTex.dispose(); pulseDotTex = null; }

    if (renderer) {
      renderer.dispose();
      renderer = null;
    }
    scene = null;
    camera = null;
    pickableMeshes = [];
    nodeRecords.clear();
    linkRecords = [];
    pulseItems = [];
    window.__THREE_RENDERER_ACTIVE__ = false;
    window.__GRAPH_3D_STATE__.rendererActive = false;
  }

  function resizeThreeViewport() {
    if (!renderer || !camera) return;
    const canvas = document.getElementById('syndicate-canvas');
    if (!canvas || !canvas.parentElement) return;
    const rect = canvas.parentElement.getBoundingClientRect();
    const w = Math.max(260, Math.floor(rect.width));
    const h = Math.max(220, Math.floor(rect.height));
    camera.aspect = w / h;
    camera.updateProjectionMatrix();
    renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2.0));
    renderer.setSize(w, h, false);
  }

  function disposeGroupChildren(grp) {
    if (!grp) return;
    while (grp.children.length > 0) {
      const obj = grp.children[0];
      grp.remove(obj);
      if (obj.geometry) obj.geometry.dispose();
      if (obj.material) {
        if (Array.isArray(obj.material)) obj.material.forEach(function (m) { m.dispose(); });
        else obj.material.dispose();
      }
    }
  }

  function computeCurvedPathway(srcNode, dstNode, edgeIdx, tierKind) {
    const p0 = new THREE.Vector3(srcNode.x, srcNode.y, srcNode.z);
    const p2 = new THREE.Vector3(dstNode.x, dstNode.y, dstNode.z);
    const mid = p0.clone().add(p2).multiplyScalar(0.5);
    const dir = p2.clone().sub(p0);
    const dist = Math.max(1.0, dir.length());
    const dirNorm = dir.clone().divideScalar(dist);

    const worldUp = Math.abs(dirNorm.y) > 0.92 ? new THREE.Vector3(1, 0, 0) : new THREE.Vector3(0, 1, 0);
    const side = new THREE.Vector3().crossVectors(dirNorm, worldUp).normalize();
    const upPerp = new THREE.Vector3().crossVectors(side, dirNorm).normalize();

    let arcAmt;
    let twistAng;
    if (tierKind === 'trunk') {
      arcAmt = Math.min(54.0, dist * 0.25);
      twistAng = ((edgeIdx % 2 === 0 ? 1 : -1) * 0.48);
    } else if (tierKind === 'corridor') {
      arcAmt = Math.min(44.0, dist * 0.23);
      twistAng = ((edgeIdx % 5) - 2) * 0.42;
    } else if (tierKind === 'redirect') {
      arcAmt = Math.min(34.0, dist * 0.28);
      twistAng = ((edgeIdx % 3) - 1) * 0.65;
    } else {
      arcAmt = Math.min(24.0, dist * 0.22);
      twistAng = ((edgeIdx % 7) - 3) * 0.36;
    }

    const offset = upPerp.multiplyScalar(Math.cos(twistAng) * arcAmt)
      .add(side.multiplyScalar(Math.sin(twistAng) * arcAmt));
    const ctrl = mid.add(offset);
    ctrl.y = Math.max(HORIZON_GRID_Y + 14.0, ctrl.y);
    return new THREE.QuadraticBezierCurve3(p0, ctrl, p2);
  }

  function buildUnified3DScene() {
    if (!initThreeEngine()) return;

    disposeGroupChildren(nodesGroup);
    _liveGeo1 = null;
    _liveGeo2 = null;
    liveGrowth = [];
    disposeGroupChildren(staticCurvesGroup);
    disposeGroupChildren(activeTubesGroup);
    if (pulsesPoints) {
      worldGroup.remove(pulsesPoints);
      pulsesPoints.geometry.dispose();
      pulsesPoints.material.dispose();
      pulsesPoints = null;
    }

    pickableMeshes = [];
    nodeRecords.clear();
    linkRecords = [];
    pulseItems = [];

    const sphereGeoTier0 = new THREE.SphereGeometry(1.0, 38, 28);
    const sphereGeoTier1 = new THREE.SphereGeometry(1.0, 30, 22);
    const sphereGeoTier2 = new THREE.SphereGeometry(1.0, 22, 16);

    // 1. Build 3D Volumetric Spheres + Rim Glow Auras
    for (const n of graphData.nodes) {
      const tl = Number(n.tier_level ?? (n.is_anchor ? 1 : 2));
      const rad = Number(n.radius || (tl === 0 ? 7.5 : tl === 1 ? 4.5 : 2.8));
      const colHex = n.color || (tl === 0 ? '#60A5FA' : tl === 1 ? '#06B6D4' : '#10B981');
      const geo = tl === 0 ? sphereGeoTier0 : tl === 1 ? sphereGeoTier1 : sphereGeoTier2;
      const mat = createVolumetricSphereMaterial(colHex, tl);

      const mesh = new THREE.Mesh(geo, mat);
      mesh.position.set(n.x, n.y, n.z);
      mesh.scale.setScalar(rad);
      mesh.userData = { nodeId: n.id, tierLevel: tl };
      nodesGroup.add(mesh);
      pickableMeshes.push(mesh);

      let auraSprite = null;
      let auraMat = null;
      if (tl === 0 || tl === 1 || n.verify_grade === 'BOUNTY_LOCKED_3X') {
        auraMat = new THREE.SpriteMaterial({
          map: radialGlowTex,
          color: new THREE.Color(colHex),
          transparent: true,
          opacity: tl === 0 ? 0.36 : tl === 1 ? 0.26 : 0.14,
          depthWrite: false,
          blending: THREE.AdditiveBlending,
        });
        auraSprite = new THREE.Sprite(auraMat);
        auraSprite.position.set(n.x, n.y, n.z);
        const auraScale = tl === 0 ? rad * 4.2 : tl === 1 ? rad * 3.5 : rad * 2.6;
        auraSprite.scale.set(auraScale, auraScale, 1.0);
        nodesGroup.add(auraSprite);
      }

      nodeRecords.set(n.id, {
        node: n,
        mesh: mesh,
        mat: mat,
        auraSprite: auraSprite,
        auraMat: auraMat,
        baseOpacity: tl === 0 ? 0.92 : 1.0,
        baseAuraOpacity: auraMat ? auraMat.opacity : 0,
        baseRadius: rad,
        baseColor: colHex,
      });
    }

    // 2. Build Curved 3D Fiber-Optic Pathways + Backbone Tubes + Directional Traffic Pulses
    for (let idx = 0; idx < graphData.links.length; idx++) {
      const l = graphData.links[idx];
      const src = nodeById.get(l.source);
      const dst = nodeById.get(l.target);
      if (!src || !dst) continue;

      const tk = l.tier_kind || 'syndicate';
      const curve = computeCurvedPathway(src, dst, idx, tk);
      const colHex = l.color || (tk === 'trunk' ? '#60A5FA' : tk === 'corridor' ? '#38BDF8' : '#10B981');
      const segs = tk === 'trunk' || tk === 'corridor' ? 32 : 22;
      const curvePts = curve.getPoints(segs);
      const lineGeo = new THREE.BufferGeometry().setFromPoints(curvePts);
      const baseLineOpacity = tk === 'trunk' ? 0.78 : tk === 'corridor' ? 0.22 : tk === 'redirect' ? 0.48 : 0.30;

      const lineMat = new THREE.LineBasicMaterial({
        color: new THREE.Color(colHex),
        transparent: true,
        opacity: baseLineOpacity,
        depthWrite: false,
      });
      const lineMesh = new THREE.Line(lineGeo, lineMat);
      staticCurvesGroup.add(lineMesh);

      // Luminous translucent 3D outer fiber-optic tube sheath on Macro Trunks & Primary Corridors
      let trunkTube = null;
      let trunkMat = null;
      if (tk === 'trunk' || (tk === 'corridor' && (l.weight || 1) >= 4)) {
        const tubeRadius = tk === 'trunk' ? 1.35 : 0.72;
        const tubeGeo = new THREE.TubeGeometry(curve, 28, tubeRadius, 7, false);
        trunkMat = new THREE.MeshBasicMaterial({
          color: new THREE.Color(colHex),
          transparent: true,
          opacity: tk === 'trunk' ? 0.20 : 0.11,
          depthWrite: false,
          blending: THREE.AdditiveBlending,
        });
        trunkTube = new THREE.Mesh(tubeGeo, trunkMat);
        staticCurvesGroup.add(trunkTube);
      }

      const recIdx = linkRecords.length;
      linkRecords.push({
        idx: recIdx,
        link: l,
        src: src,
        dst: dst,
        curve: curve,
        tierKind: tk,
        lineMesh: lineMesh,
        lineMat: lineMat,
        baseLineOpacity: baseLineOpacity,
        trunkTube: trunkTube,
        trunkMat: trunkMat,
        baseTrunkOpacity: trunkMat ? trunkMat.opacity : 0,
        baseColor: colHex,
      });

      // Spawn directional data-flow pulses streaming Source -> Hub -> Target
      const pulseCountForEdge = tk === 'trunk' ? 4 : tk === 'corridor' ? 2 : 1;
      const rgb = hexToRgb01(colHex);
      for (let p = 0; p < pulseCountForEdge; p++) {
        pulseItems.push({
          recIdx: recIdx,
          t: ((idx * 0.19 + p * (1.0 / pulseCountForEdge)) % 1.0),
          speed: tk === 'trunk' ? 0.24 : tk === 'corridor' ? 0.30 : 0.36 + (idx % 5) * 0.03,
          baseSize: tk === 'trunk' ? 5.6 : tk === 'corridor' ? 4.4 : 3.5,
          r: Math.min(1.0, rgb.r * 0.65 + 0.35),
          g: Math.min(1.0, rgb.g * 0.65 + 0.35),
          b: Math.min(1.0, rgb.b * 0.65 + 0.35),
        });
      }
    }

    // Build unified GPU Points buffer for 60 FPS directional pulses
    const pLen = pulseItems.length;
    pulsePosArray = new Float32Array(pLen * 3);
    pulseColArray = new Float32Array(pLen * 3);
    pulseSizeArray = new Float32Array(pLen);
    const pulseAlphaArray = new Float32Array(pLen);
    for (let i = 0; i < pLen; i++) {
      const pi = pulseItems[i];
      pulseColArray[i * 3] = pi.r;
      pulseColArray[i * 3 + 1] = pi.g;
      pulseColArray[i * 3 + 2] = pi.b;
      pulseSizeArray[i] = pi.baseSize;
      pulseAlphaArray[i] = 0.85;
    }
    const pulseGeo = new THREE.BufferGeometry();
    pulseGeo.setAttribute('position', new THREE.BufferAttribute(pulsePosArray, 3));
    pulseGeo.setAttribute('aColor', new THREE.BufferAttribute(pulseColArray, 3));
    pulseGeo.setAttribute('aSize', new THREE.BufferAttribute(pulseSizeArray, 1));
    pulseGeo.setAttribute('aAlpha', new THREE.BufferAttribute(pulseAlphaArray, 1));
    pulsesPoints = new THREE.Points(pulseGeo, createPulsePointsMaterial());
    pulsesPoints.frustumCulled = false;
    pulsesPoints.renderOrder = 15;
    worldGroup.add(pulsesPoints);

    populateRouteDatalist();
    applyHighlightStateToScene();
  }

  /* ------------------------------------------------------------------
   * REALTIME LIVE GROWTH
   * ------------------------------------------------------------------
   * The /ws/live socket pushes `new_nodes` (rows discovered since the last
   * frame). We add ONLY those onto the existing scene instead of re-running
   * buildUnified3DScene() (which would rebuild 300+ spheres out of view and
   * visibly stutter the demo). Each new node fades + scales in; its local
   * edges are drawn as fading pathways and then handed to the normal
   * highlight pass on the next frame.
   */

  var LIVE_NODE_ANIM_MS = 1250;

  function placeNewNodeNear(node, anchorNodes) {
    // Position near an already-rendered neighbour when we can find one on the
    // same root domain; otherwise drop it into a deterministic orbital ring so
    // it is guaranteed on-screen (the graph is a fixed 3D stage, not physics).
    var neighbours = [];
    var rd = String(node.root_domain || node.host || '').toLowerCase();
    if (rd) {
      for (var i = 0; i < anchorNodes.length; i++) {
        var a = anchorNodes[i];
        if (String(a.root_domain || '').toLowerCase() === rd) neighbours.push(a);
      }
    }
    if (neighbours.length) {
      var host = neighbours[0];
      var jitter = 16.0;
      return {
        x: host.x + (Math.random() - 0.5) * jitter,
        y: host.y + (Math.random() - 0.5) * jitter * 0.5,
        z: host.z + (Math.random() - 0.5) * jitter,
      };
    }
    // Deterministic golden-angle ring: spreads arrivals evenly over a band.
    var idx = liveNodeSeq++;
    var golden = 2.399963229728653; // pi * (3 - sqrt(5))
    var ang = idx * golden;
    var radius = 210.0 + (idx % 7) * 26.0;
    return {
      x: Math.cos(ang) * radius,
      y: -18.0 + ((idx * 37) % 130),
      z: Math.sin(ang) * radius,
    };
  }

  function tierLevelForLiveNode(node) {
    var grade = String(node.verify_grade || 'UNVERIFIED');
    if (grade === 'BOUNTY_LOCKED_3X') return 1;
    return 2;
  }

  function colorForLiveNode(node) {
    var status = String(node.status || 'CANDIDATE').toUpperCase();
    var grade = String(node.verify_grade || 'UNVERIFIED');
    if (status === 'VERIFIED' || status === 'SUBMITTED') return '#10B981';
    if (grade === 'FLAKY_TRANSIENT') return '#F59E0B';
    if (status === 'REJECTED' || status === 'DEAD') return '#64748B';
    return '#38BDF8'; // freshly discovered candidate
  }

  function appendLiveNodes(incoming) {
    if (!Array.isArray(incoming) || incoming.length === 0) return 0;
    var added = 0;
    var anchors = graphData.nodes;

    for (var i = 0; i < incoming.length; i++) {
      var raw = incoming[i] || {};
      var canonicalKey = String(raw.canonical_key || '');
      if (!canonicalKey) { window.__LIVE_GRAPH_STATE__.failed++; continue; }
      // Already on the stage (duplicate frame, or the REST graph caught up first).
      if (nodeById.has(canonicalKey)) { window.__LIVE_GRAPH_STATE__.duplicate++; continue; }

      var tl = tierLevelForLiveNode(raw);
      var colHex = colorForLiveNode(raw);
      var pos = placeNewNodeNear(
        { root_domain: raw.root_domain, host: raw.host },
        anchors
      );
      var radius = tl === 1 ? 4.5 : 2.8;

      var node = {
        id: canonicalKey,
        label: canonicalKey,
        short_hud_label: canonicalKey.length <= 28 ? canonicalKey : canonicalKey.slice(0, 26) + '..',
        type: 'target_site',
        is_anchor: false,
        tier_level: tl,
        node_tier: tl === 1 ? 'syndicate_hub' : 'target_site',
        radius: radius,
        color: colHex,
        canonical_key: canonicalKey,
        host: raw.host || '',
        root_domain: raw.root_domain || '',
        status: raw.status || 'CANDIDATE',
        tier: Number(raw.tier || 1),
        category: raw.category || 'JUDOL',
        score: Number(raw.heuristic_score || 0),
        verify_grade: raw.verify_grade || 'UNVERIFIED',
        verify_passes: 0,
        title: '',
        x: pos.x, y: pos.y, z: pos.z,
        fx_hint: pos.x, fy_hint: pos.z, fz_hint: pos.y,
        degree: 0,
        connected_sites_count: 0,
        cluster_id: 'LIVE',
        cluster_name: 'Live Discovery Stream',
        cluster_color: '#38BDF8',
        __live: true,
      };

      graphData.nodes.push(node);
      nodeById.set(node.id, node);
      adjList.set(node.id, []);

      if (!renderer || !scene || !nodesGroup) {
        // Renderer not up yet (user is on another tab): graphData already has it,
        // so the scene picks it up the next time the clusters view is opened.
        window.__LIVE_GRAPH_STATE__.applied++;
        added++;
        continue;
      }

      var geo = tl <= 1 ? sphereGeoTier1Live() : sphereGeoTier2Live();
      var mat = createVolumetricSphereMaterial(colHex, tl);
      var mesh = new THREE.Mesh(geo, mat);
      mesh.position.set(node.x, node.y, node.z);
      mesh.scale.setScalar(radius * 0.05); // start tiny, grow in
      mesh.userData = { nodeId: node.id, tierLevel: tl };
      nodesGroup.add(mesh);
      pickableMeshes.push(mesh);

      var auraSprite = null;
      var auraMat = null;
      if (tl === 0 || tl === 1 || node.verify_grade === 'BOUNTY_LOCKED_3X') {
        auraMat = new THREE.SpriteMaterial({
          map: radialGlowTex,
          color: new THREE.Color(colHex),
          transparent: true,
          opacity: 0.0,
          depthWrite: false,
          blending: THREE.AdditiveBlending,
        });
        auraSprite = new THREE.Sprite(auraMat);
        auraSprite.position.set(node.x, node.y, node.z);
        var auraScale = tl === 0 ? radius * 4.2 : tl === 1 ? radius * 3.5 : radius * 2.6;
        auraSprite.scale.set(auraScale, auraScale, 1.0);
        nodesGroup.add(auraSprite);
      }

      var rec = {
        node: node,
        mesh: mesh,
        mat: mat,
        auraSprite: auraSprite,
        auraMat: auraMat,
        baseOpacity: tl === 0 ? 0.92 : 1.0,
        baseAuraOpacity: auraMat ? (tl === 1 ? 0.26 : 0.14) : 0,
        baseRadius: radius,
        baseColor: colHex,
      };
      nodeRecords.set(node.id, rec);

      liveGrowth.push({
        rec: rec,
        t0: performance.now(),
        dur: LIVE_NODE_ANIM_MS,
        baseRadius: radius,
        baseAuraOpacity: rec.baseAuraOpacity,
      });

      window.__LIVE_GRAPH_STATE__.applied++;
      window.__LIVE_GRAPH_STATE__.lastApplyAt = Date.now();
      added++;
    }

    if (added > 0) {
      refreshLiveGraphStatsPill();
    }
    return added;
  }

  // Shared low-poly geometries for live arrivals (created lazily, reused).
  var _liveGeo1 = null;
  var _liveGeo2 = null;
  function sphereGeoTier1Live() {
    if (!_liveGeo1) _liveGeo1 = new THREE.SphereGeometry(1.0, 30, 22);
    return _liveGeo1;
  }
  function sphereGeoTier2Live() {
    if (!_liveGeo2) _liveGeo2 = new THREE.SphereGeometry(1.0, 22, 16);
    return _liveGeo2;
  }

  function refreshLiveGraphStatsPill() {
    var pillEl = document.getElementById('graph-stats-pill');
    if (!pillEl) return;
    var liveCount = graphData.nodes.filter(function (n) { return n.__live; }).length;
    pillEl.textContent =
      (graphData.summary.backbone_count || 0) + ' BACKBONES // ' +
      (graphData.clusters.length || 0) + ' SYNDICATES // ' +
      graphData.nodes.length + ' NODES // ' +
      graphData.links.length + ' PATHWAYS' +
      (liveCount ? ' // ' + liveCount + ' LIVE' : '');
  }

  /* Ease-out growth for freshly appended nodes (called from the render loop). */
  function updateLiveGrowthAnimation(now) {
    if (liveGrowth.length === 0) return;
    var stillGrowing = [];
    for (var i = 0; i < liveGrowth.length; i++) {
      var g = liveGrowth[i];
      if (!g.rec || !g.rec.mesh) continue;
      var u = Math.min(1.0, (now - g.t0) / g.dur);
      var ease = 1.0 - Math.pow(1.0 - u, 3);
      // Overshoot slightly, then settle: reads as "new node popping in".
      var pop = u >= 1.0 ? 1.0 : (1.0 + Math.sin(u * Math.PI) * 0.28) * ease;
      g.rec.mesh.scale.setScalar(g.baseRadius * pop);
      if (g.rec.auraMat) {
        g.rec.auraMat.opacity = g.baseAuraOpacity * ease;
      }
      g.rec.mesh.material.uniforms.uDimFactor.value = Math.max(0.08, ease);
      if (u < 1.0) {
        stillGrowing.push(g);
      } else {
        // Settle exactly onto the same visual state the highlight pass uses.
        g.rec.mesh.material.uniforms.uDimFactor.value = 1.0;
        if (g.rec.auraMat) g.rec.auraMat.opacity = g.baseAuraOpacity;
      }
    }
    liveGrowth = stillGrowing;
  }

  /* Populate searchable <datalist> for A -> B Route Explorer */
  function populateRouteDatalist() {    const dl = document.getElementById('route-nodes-datalist');
    if (!dl) return;
    const opts = graphData.nodes.slice(0, 340).map(function (n) {
      return '<option value="' + escHtml(n.id) + '">' + escHtml(n.label) + ' (' + escHtml(n.cluster_id || n.node_tier) + ')</option>';
    });
    dl.innerHTML = opts.join('');
  }

  /* Compute Multi-Hop Connected Subgraph around a Selected Node */
  function computeMultiHopSubgraph(seedId, maxHops) {
    highlightedNodeIds.clear();
    highlightedHopMap.clear();
    highlightedLinkIndices.clear();
    activeRoute = null;

    if (!seedId || !nodeById.has(seedId)) return;
    const seedNode = nodeById.get(seedId);
    const seedTier = Number(seedNode.tier_level ?? 2);

    highlightedNodeIds.add(seedId);
    highlightedHopMap.set(seedId, 0);
    const queue = [{ id: seedId, hop: 0 }];
    let head = 0;

    while (head < queue.length) {
      const cur = queue[head++];
      if (cur.hop >= maxHops) continue;
      const curNode = nodeById.get(cur.id);
      const curTier = Number(curNode?.tier_level ?? 2);

      // Smart expansion rule: when tracing 2-Hop from a Target Site or Syndicate Hub,
      // show the Tier-0 Backbone Core it rides on, WITHOUT fanning out from that Backbone Core
      // into unrelated syndicates (unless Full Jaringan maxHops >= 10 is chosen!).
      if (maxHops <= 2 && seedTier > 0 && curTier === 0 && cur.id !== seedId) {
        continue;
      }

      const neighbors = adjList.get(cur.id) || [];
      for (const edgeRef of neighbors) {
        const nbNode = nodeById.get(edgeRef.neighborId);
        if (!nbNode) continue;
        // Skip BACKBONE_TRUNK edges during local 2-hop site trace unless tracing a Backbone or Full Network
        if (maxHops <= 2 && seedTier > 0 && edgeRef.link.type === 'BACKBONE_TRUNK') {
          continue;
        }
        highlightedLinkIndices.add(edgeRef.linkIdx);
        if (!highlightedNodeIds.has(edgeRef.neighborId)) {
          highlightedNodeIds.add(edgeRef.neighborId);
          highlightedHopMap.set(edgeRef.neighborId, cur.hop + 1);
          queue.push({ id: edgeRef.neighborId, hop: cur.hop + 1 });
        }
      }
    }
  }

  /* Rebuild Glowing 3D Fiber-Optic Tubes on Active Illuminated Pathways & Dim Non-Connected to 10% */
  function applyHighlightStateToScene() {
    disposeGroupChildren(activeTubesGroup);

    const hasTrace = highlightedNodeIds.size > 0;
    const hasClusterFilter = !hasTrace && Boolean(selectedClusterId);
    const liveGrowingIds = new Set();
    for (let gi = 0; gi < liveGrowth.length; gi++) {
      if (liveGrowth[gi].rec) liveGrowingIds.add(liveGrowth[gi].rec.node.id);
    }

    for (const [nid, rec] of nodeRecords.entries()) {
      const n = rec.node;
      const typeMatch = graphTypeFilter === 'ALL' || n.type === graphTypeFilter || (graphTypeFilter === 'INFRA_CLUSTER' && n.tier_level <= 1);
      rec.mesh.visible = typeMatch;
      if (rec.auraSprite) rec.auraSprite.visible = typeMatch;
      if (!typeMatch) continue;

      let dim = 1.0;
      let rimBoost = n.tier_level === 0 ? 1.65 : n.tier_level === 1 ? 1.30 : 0.88;
      let scaleMult = 1.0;

      if (hasTrace) {
        if (highlightedNodeIds.has(nid)) {
          dim = 1.0;
          rimBoost *= 1.45;
          if (nid === selectedNodeId || (activeRoute && (nid === activeRoute.fromId || nid === activeRoute.toId))) {
            scaleMult = 1.28;
          } else {
            scaleMult = 1.10;
          }
        } else {
          dim = 0.10;
        }
      } else if (hasClusterFilter) {
        if (n.cluster_id === selectedClusterId) {
          dim = 1.0;
          rimBoost *= 1.35;
          scaleMult = 1.12;
        } else {
          dim = 0.14;
        }
      }

      if (liveGrowingIds.has(nid)) {
        // A freshly discovered node is mid fade/scale-in: let the growth animator
        // own its transform this frame, but still honour filter visibility.
        continue;
      }

      rec.mat.uniforms.uDimFactor.value = dim;
      rec.mat.uniforms.uRimBoost.value = rimBoost;
      rec.mesh.scale.setScalar(rec.baseRadius * scaleMult);
      if (rec.auraMat) {
        rec.auraMat.opacity = dim < 0.25 ? rec.baseAuraOpacity * 0.08 : rec.baseAuraOpacity * (hasTrace ? 1.45 : 1.0);
      }
    }

    // Update curves & spawn glowing 3D TubeGeometry sheaths along traced pathways
    const activeTubeLimit = 140;
    let tubesBuilt = 0;

    for (let i = 0; i < linkRecords.length; i++) {
      const lr = linkRecords[i];
      const vis = nodeRecords.get(lr.src.id)?.mesh.visible && nodeRecords.get(lr.dst.id)?.mesh.visible;
      lr.lineMesh.visible = Boolean(vis);
      if (lr.trunkTube) lr.trunkTube.visible = Boolean(vis);
      if (!vis) continue;

      let isLit = false;
      if (hasTrace) {
        isLit = highlightedLinkIndices.has(i);
        lr.lineMat.opacity = isLit ? 0.96 : 0.07;
        if (lr.trunkMat) lr.trunkMat.opacity = isLit ? 0.34 : 0.025;
      } else if (hasClusterFilter) {
        isLit = lr.link.cluster_id === selectedClusterId;
        lr.lineMat.opacity = isLit ? 0.92 : 0.08;
        if (lr.trunkMat) lr.trunkMat.opacity = isLit ? 0.28 : 0.03;
      } else {
        lr.lineMat.opacity = lr.baseLineOpacity;
        if (lr.trunkMat) lr.trunkMat.opacity = lr.baseTrunkOpacity;
      }

      if ((hasTrace || hasClusterFilter) && isLit && tubesBuilt < activeTubeLimit) {
        tubesBuilt++;
        const isRouteHighway = Boolean(activeRoute);
        const tubeCol = isRouteHighway ? '#22D3EE' : lr.baseColor;
        const tubeRad = isRouteHighway ? 1.45 : (lr.tierKind === 'corridor' || lr.tierKind === 'trunk' ? 1.15 : 0.78);
        const tubeGeo = new THREE.TubeGeometry(lr.curve, 28, tubeRad, 8, false);
        const tubeMat = new THREE.MeshBasicMaterial({
          color: new THREE.Color(tubeCol),
          transparent: true,
          opacity: isRouteHighway ? 0.42 : 0.28,
          depthWrite: false,
          blending: THREE.AdditiveBlending,
        });
        activeTubesGroup.add(new THREE.Mesh(tubeGeo, tubeMat));
      }
    }

    // Update pulse brightness & size attributes
    if (pulsesPoints) {
      const alphaAttr = pulsesPoints.geometry.getAttribute('aAlpha');
      const sizeAttr = pulsesPoints.geometry.getAttribute('aSize');
      for (let i = 0; i < pulseItems.length; i++) {
        const pi = pulseItems[i];
        const lr = linkRecords[pi.recIdx];
        if (!lr || !lr.lineMesh.visible) {
          alphaAttr.array[i] = 0.0;
          continue;
        }
        if (hasTrace) {
          const lit = highlightedLinkIndices.has(pi.recIdx);
          alphaAttr.array[i] = lit ? 1.0 : 0.05;
          sizeAttr.array[i] = lit ? pi.baseSize * 2.15 : pi.baseSize * 0.7;
        } else if (hasClusterFilter) {
          const lit = lr.link.cluster_id === selectedClusterId;
          alphaAttr.array[i] = lit ? 1.0 : 0.07;
          sizeAttr.array[i] = lit ? pi.baseSize * 1.85 : pi.baseSize * 0.75;
        } else {
          alphaAttr.array[i] = 0.88;
          sizeAttr.array[i] = pi.baseSize;
        }
      }
      alphaAttr.needsUpdate = true;
      sizeAttr.needsUpdate = true;
    }

    window.__GRAPH_3D_STATE__.hopDepth = hopDepth;
    window.__GRAPH_3D_STATE__.highlightedNodes = highlightedNodeIds.size;
    window.__GRAPH_3D_STATE__.highlightedEdges = highlightedLinkIndices.size;
    window.__GRAPH_3D_STATE__.activeRoutePath = activeRoute ? activeRoute.nodeIds.slice() : [];
  }

  /* Frame Camera Smoothly Around Any Subset of Nodes */
  function flyCameraToNodeSet(nodeIdsIter, minDistFloor, durationMs) {
    const pts = [];
    for (const nid of nodeIdsIter) {
      const n = nodeById.get(nid);
      if (n) pts.push(n);
    }
    if (!pts.length) return;

    let minX = Infinity, maxX = -Infinity;
    let minY = Infinity, maxY = -Infinity;
    let minZ = Infinity, maxZ = -Infinity;
    for (const p of pts) {
      if (p.x < minX) minX = p.x;
      if (p.x > maxX) maxX = p.x;
      if (p.y < minY) minY = p.y;
      if (p.y > maxY) maxY = p.y;
      if (p.z < minZ) minZ = p.z;
      if (p.z > maxZ) maxZ = p.z;
    }
    const cx = (minX + maxX) * 0.5;
    const cy = (minY + maxY) * 0.5;
    const cz = (minZ + maxZ) * 0.5;
    let maxRad = 0;
    for (const p of pts) {
      const d = Math.hypot(p.x - cx, p.y - cy, p.z - cz);
      if (d > maxRad) maxRad = d;
    }
    const targetDist = Math.max(minDistFloor || 95.0, Math.min(720.0, maxRad * 2.25 + 65.0));
    startCameraGlide(new THREE.Vector3(cx, cy, cz), targetDist, window.camYaw, Math.max(0.16, Math.min(0.46, window.camPitch)), durationMs || 650);
  }

  /* Select a Node & Activate Live Multi-Hop Path Illumination */
  function selectNodeAndTrace(nodeId, flyCamera, closeUpDive) {
    const n = nodeById.get(nodeId);
    if (!n) return;
    selectedNodeId = nodeId;
    if (n.cluster_id && n.cluster_id !== 'BACKBONE' && n.cluster_id !== 'SINGLETON') {
      selectedClusterId = n.cluster_id;
    }
    renderSyndicateIslandsRail();
    computeMultiHopSubgraph(nodeId, hopDepth);
    applyHighlightStateToScene();
    renderConnectedPathwayDossier(n);

    if (selectedPointLight) {
      selectedPointLight.position.set(n.x, n.y + 8, n.z + 8);
      selectedPointLight.intensity = 2.2;
    }

    if (flyCamera) {
      if (closeUpDive) {
        startCameraGlide(new THREE.Vector3(n.x, n.y, n.z), 68.0, window.camYaw, 0.22, 550);
      } else if (highlightedNodeIds.size >= 2 && highlightedNodeIds.size <= 45) {
        // Frame the selected node slightly weighted toward its connected neighborhood
        let sx = n.x * 2.0, sy = n.y * 2.0, sz = n.z * 2.0, wSum = 2.0;
        let maxR = 25.0;
        for (const hid of highlightedNodeIds) {
          const hn = nodeById.get(hid);
          if (!hn) continue;
          sx += hn.x; sy += hn.y; sz += hn.z; wSum += 1.0;
          maxR = Math.max(maxR, Math.hypot(hn.x - n.x, hn.y - n.y, hn.z - n.z));
        }
        const pivot = new THREE.Vector3(sx / wSum, sy / wSum, sz / wSum);
        const dist = Math.max(105.0, Math.min(340.0, maxR * 1.85 + 52.0));
        startCameraGlide(pivot, dist, window.camYaw, 0.24, 650);
      } else {
        startCameraGlide(new THREE.Vector3(n.x, n.y, n.z), 155.0, window.camYaw, 0.24, 650);
      }
    }
  }

  /* Fuzzy Lookup for Searchable Route Inputs */
  function resolveNodeInput(queryStr) {
    const q = String(queryStr || '').trim().toLowerCase();
    if (!q) return null;
    for (const n of graphData.nodes) {
      if (n.id.toLowerCase() === q || n.label.toLowerCase() === q) return n;
    }
    for (const n of graphData.nodes) {
      if (n.id.toLowerCase().includes(q) || n.label.toLowerCase().includes(q)) return n;
    }
    return null;
  }

  /* BFS Shortest Route Tracer (Site A -> ... -> Site B) */
  function traceShortestRoute(fromRaw, toRaw) {
    const startNode = resolveNodeInput(fromRaw);
    const goalNode = resolveNodeInput(toRaw);
    if (!startNode || !goalNode) {
      if (typeof showToast === 'function') {
        showToast('TITIK TIDAK DITEMUKAN', 'Pilih atau ketik nama domain/hub yang ada di jaringan 3D.', 'warn');
      }
      return false;
    }
    if (startNode.id === goalNode.id) {
      selectNodeAndTrace(startNode.id, true, false);
      return true;
    }

    const prevNode = new Map([[startNode.id, null]]);
    const prevEdge = new Map();
    const q = [startNode.id];
    let head = 0;

    while (head < q.length) {
      const cur = q[head++];
      if (cur === goalNode.id) break;
      const nbs = adjList.get(cur) || [];
      for (const edgeRef of nbs) {
        if (!prevNode.has(edgeRef.neighborId)) {
          prevNode.set(edgeRef.neighborId, cur);
          prevEdge.set(edgeRef.neighborId, edgeRef);
          q.push(edgeRef.neighborId);
        }
      }
    }

    if (!prevNode.has(goalNode.id)) {
      if (typeof showToast === 'function') {
        showToast('TIDAK ADA JALUR', 'Kedua simpul berada pada komponen terpisah.', 'warn');
      }
      return false;
    }

    const seqNodes = [];
    const seqLinkIdx = [];
    const steps = [];
    let cur = goalNode.id;
    while (cur !== null) {
      seqNodes.push(cur);
      const pe = prevEdge.get(cur);
      if (pe) {
        seqLinkIdx.push(pe.linkIdx);
        steps.push({
          from: prevNode.get(cur),
          to: cur,
          type: pe.link.type,
          reason: pe.link.reason,
        });
      }
      cur = prevNode.get(cur) ?? null;
    }
    seqNodes.reverse();
    seqLinkIdx.reverse();
    steps.reverse();

    selectedNodeId = startNode.id;
    highlightedNodeIds = new Set(seqNodes);
    highlightedHopMap = new Map();
    seqNodes.forEach(function (nid, idx) { highlightedHopMap.set(nid, idx); });
    highlightedLinkIndices = new Set(seqLinkIdx);
    activeRoute = {
      fromId: startNode.id,
      toId: goalNode.id,
      nodeIds: seqNodes,
      linkIndices: seqLinkIdx,
      steps: steps,
    };

    const inpA = document.getElementById('route-input-a');
    const inpB = document.getElementById('route-input-b');
    if (inpA) inpA.value = startNode.id;
    if (inpB) inpB.value = goalNode.id;

    applyHighlightStateToScene();
    renderRouteDossier(activeRoute);
    flyCameraToNodeSet(seqNodes, 135.0, 720);
    return true;
  }

  /* Right Panel: Connected Sites & Pathway Dossier */
  function renderConnectedPathwayDossier(node) {
    const titleEl = document.getElementById('graph-inspector-title');
    if (titleEl) titleEl.textContent = 'Connected Sites & Pathway Dossier';
    const box = document.getElementById('graph-node-detail');
    if (!box) return;

    const tl = Number(node.tier_level ?? 2);
    const tierBadge = tl === 0
      ? '<span class="badge b-ice">BACKBONE CORE</span>'
      : tl === 1
        ? '<span class="badge b-amber">SYNDICATE HUB</span>'
        : '<span class="badge b-emerald">TARGET SITE</span>';

    const directEdges = (adjList.get(node.id) || []).map(function (r) { return r; });
    const connectedSites = [];
    for (const hid of highlightedNodeIds) {
      if (hid === node.id) continue;
      const hn = nodeById.get(hid);
      if (hn && hn.tier_level === 2) {
        connectedSites.push({ node: hn, hop: highlightedHopMap.get(hid) || 1 });
      }
    }
    connectedSites.sort(function (a, b) {
      return a.hop - b.hop || Number(b.node.score || 0) - Number(a.node.score || 0);
    });

    const clusterTarget = (node.cluster_id && node.cluster_id !== 'BACKBONE' && node.cluster_id !== 'SINGLETON')
      ? node.cluster_id
      : (graphData.clusters[0]?.cluster_id || 'SYND-01');
    const clusterShort = (graphData.clusters.find(function (c) { return c.cluster_id === clusterTarget; })?.short_label) || clusterTarget;

    box.innerHTML = [
      '<div style="margin-bottom:10px;">',
      '  <div style="display:flex;justify-content:space-between;align-items:center;gap:6px;flex-wrap:wrap;">',
      '    ' + tierBadge,
      '    <span class="badge b-emerald">' + highlightedNodeIds.size + ' Node // ' + highlightedLinkIndices.size + ' Jalur Aktif</span>',
      '  </div>',
      '  <div class="mono" style="font-size:13px;font-weight:600;color:var(--text);margin-top:6px;word-break:break-all;">' + escHtml(node.label) + '</div>',
      '  <div class="sec-sub" style="margin-top:2px;">' + escHtml(node.cluster_name || '') + '</div>',
      node.title ? '  <div class="sec-sub" style="margin-top:2px;color:#C9D1D9;">' + escHtml(node.title) + '</div>' : '',
      '</div>',
      '<div style="display:grid;grid-template-columns:1fr 1fr;gap:6px;margin-bottom:8px;">',
      '  <button class="btn-xs btn-subtle-emerald" onclick="flyToConnectedPath()">Fly to Connected Path</button>',
      '  <button class="btn-xs" onclick="clearGraphTrace()">Reset Highlight</button>',
      '  <button class="btn-xs" onclick="setRouteEndpoint(\'A\', \'' + escHtml(node.id) + '\')">Jadikan Titik A</button>',
      '  <button class="btn-xs" onclick="setRouteEndpoint(\'B\', \'' + escHtml(node.id) + '\')">Lacak ke Titik B</button>',
      '  <button class="btn-xs btn-primary" id="btn-dossier-filter-vault" onclick="filterVaultByCluster(\'' + escHtml(clusterTarget) + '\', \'' + escHtml(clusterShort) + '\')">Buka di Threat Vault</button>',
      node.canonical_key
        ? '  <button class="btn-xs btn-subtle-emerald" onclick="openInVaultInspector(\'' + escHtml(node.canonical_key) + '\')">Inspect Forensik</button>'
        : '  <button class="btn-xs" onclick="focusSyndicateIsland(\'' + escHtml(clusterTarget) + '\', true)">Fokus Sindikat</button>',
      '</div>',
      '<div class="insp-label"><span>JALUR KETERHUBUNGAN AKTIF (' + directEdges.length + ' RUTE LANGSUNG)</span></div>',
      directEdges.slice(0, 10).map(function (er) {
        const peer = nodeById.get(er.neighborId);
        const peerLbl = peer ? peer.label : er.neighborId;
        return (
          '<div class="pass-item" style="cursor:pointer;" onclick="flyAndSelectNode3D(\'' + escHtml(er.neighborId) + '\')">' +
          '  <div class="mono" style="color:var(--ice);font-size:10.5px;">' + escHtml(er.link.type) + ' -&gt; ' + escHtml(peerLbl) + '</div>' +
          '  <div class="sec-sub" style="font-size:11px;margin-top:2px;">' + escHtml(er.link.reason) + '</div>' +
          '</div>'
        );
      }).join(''),
      '<div class="insp-label" style="margin-top:10px;"><span>DAFTAR SITUS TERHUBUNG [' + connectedSites.length + ']</span></div>',
      connectedSites.length
        ? '<div style="display:flex;flex-direction:column;gap:4px;">' +
          connectedSites.slice(0, 24).map(function (item) {
            const ckey = item.node.canonical_key || item.node.id;
            return (
              '<div class="sig-row" style="align-items:center;">' +
              '  <div style="min-width:0;cursor:pointer;" onclick="flyAndSelectNode3D(\'' + escHtml(item.node.id) + '\')">' +
              '    <span class="mono" style="color:var(--ice);word-break:break-all;">' + escHtml(ckey) + '</span>' +
              '    <span class="badge b-slate" style="margin-left:4px;">HOP ' + item.hop + '</span>' +
              '  </div>' +
              '  <button class="btn-xs" style="padding:2px 6px;font-size:10px;" onclick="openInVaultInspector(\'' + escHtml(ckey) + '\')">Inspect</button>' +
              '</div>'
            );
          }).join('') +
          '</div>'
        : '<div class="sec-sub">Klik tombol 2-Hop atau Full Jaringan di atas untuk memperluas jangkauan situs terhubung.</div>',
    ].join('');
  }

  /* Right Panel: Multi-Hop A -> B Route Dossier */
  function renderRouteDossier(route) {
    const titleEl = document.getElementById('graph-inspector-title');
    if (titleEl) titleEl.textContent = 'Multi-Hop Route Dossier (' + route.steps.length + ' Hop)';
    const box = document.getElementById('graph-node-detail');
    if (!box) return;

    const fromNode = nodeById.get(route.fromId);
    const toNode = nodeById.get(route.toId);
    const routeSites = route.nodeIds
      .map(function (id) { return nodeById.get(id); })
      .filter(function (n) { return n && n.tier_level === 2; });
    const fallbackCid = fromNode?.cluster_id && fromNode.cluster_id !== 'BACKBONE'
      ? fromNode.cluster_id
      : (graphData.clusters[0]?.cluster_id || 'SYND-01');

    box.innerHTML = [
      '<div style="margin-bottom:10px;">',
      '  <div style="display:flex;justify-content:space-between;align-items:center;gap:6px;">',
      '    <span class="badge b-emerald">RUTE LINTAS JARINGAN (' + route.steps.length + ' HOP)</span>',
      '    <button class="btn-xs" onclick="clearGraphTrace()">Reset</button>',
      '  </div>',
      '  <div class="mono" style="font-size:12px;font-weight:600;color:var(--text);margin-top:6px;word-break:break-all;">',
      '    ' + escHtml(fromNode ? fromNode.label : route.fromId) + ' <span style="color:var(--accent);">-&gt;</span> ' + escHtml(toNode ? toNode.label : route.toId),
      '  </div>',
      '</div>',
      '<div style="display:grid;grid-template-columns:1fr 1fr;gap:6px;margin-bottom:10px;">',
      '  <button class="btn-xs btn-subtle-emerald" onclick="flyToConnectedPath()">Fly Sepanjang Jalur</button>',
      '  <button class="btn-xs btn-primary" id="btn-dossier-filter-vault" onclick="filterVaultByCluster(\'' + escHtml(fallbackCid) + '\', \'' + escHtml(fallbackCid) + '\')">Buka di Threat Vault</button>',
      '</div>',
      '<div class="insp-label"><span>URUTAN JALUR &amp; BUKTI KETERHUBUNGAN (' + route.steps.length + ' LANGKAH)</span></div>',
      route.steps.map(function (st, idx) {
        const fn = nodeById.get(st.from);
        const tn = nodeById.get(st.to);
        return (
          '<div class="pass-item" style="border-color:var(--accent-border);cursor:pointer;" onclick="flyAndSelectNode3D(\'' + escHtml(st.to) + '\')">' +
          '  <div style="display:flex;justify-content:space-between;align-items:center;">' +
          '    <span class="badge b-ice">HOP ' + (idx + 1) + ' // ' + escHtml(st.type) + '</span>' +
          '  </div>' +
          '  <div class="mono" style="font-size:11px;color:var(--text);margin-top:4px;word-break:break-all;">' +
          '    ' + escHtml(fn ? fn.short_hud_label || fn.label : st.from) + ' -&gt; <strong style="color:var(--accent);">' + escHtml(tn ? tn.short_hud_label || tn.label : st.to) + '</strong>' +
          '  </div>' +
          '  <div class="sec-sub" style="margin-top:2px;">' + escHtml(st.reason) + '</div>' +
          '</div>'
        );
      }).join(''),
      '<div class="insp-label" style="margin-top:10px;"><span>DAFTAR SITUS TERHUBUNG PADA JALUR [' + routeSites.length + ']</span></div>',
      routeSites.map(function (sn) {
        const ck = sn.canonical_key || sn.id;
        return (
          '<div class="sig-row" style="align-items:center;">' +
          '  <span class="mono" style="color:var(--ice);cursor:pointer;word-break:break-all;" onclick="flyAndSelectNode3D(\'' + escHtml(sn.id) + '\')">' + escHtml(ck) + '</span>' +
          '  <button class="btn-xs" style="padding:2px 6px;font-size:10px;" onclick="openInVaultInspector(\'' + escHtml(ck) + '\')">Inspect</button>' +
          '</div>'
        );
      }).join(''),
    ].join('');
  }

  /* Render Syndicate Island Overview Dossier (Preserves 100% v3.1 Compatibility) */
  function renderSyndicateDossier3D(c, isOverviewHint) {
    const titleEl = document.getElementById('graph-inspector-title');
    if (titleEl) {
      titleEl.textContent = isOverviewHint
        ? 'Connected Sites & Pathway Dossier'
        : 'Focused Syndicate // ' + c.cluster_id;
    }
    const box = document.getElementById('graph-node-detail');
    if (!box || !c) return;
    const proofs = c.proof_summary || [];
    const keys = c.canonical_keys || [];
    box.innerHTML = [
      '<div style="margin-bottom:10px;">',
      '  <div style="display:flex;justify-content:space-between;align-items:center;gap:6px;">',
      '    <span class="badge b-emerald">' + escHtml(c.cluster_id) + '</span>',
      '    <span class="badge b-ice">T1: ' + c.tier1_count + ' | 3x Lock: ' + c.locked_3x_count + '</span>',
      '  </div>',
      '  <div class="mono" style="font-size:13px;font-weight:600;color:var(--text);margin-top:6px;">' + escHtml(c.cluster_name) + '</div>',
      '  <div class="sec-sub" style="margin-top:2px;">' + c.node_count + ' simpul sindikat • ' + c.edge_count + ' jalur lokal + terhubung ke koridor Backbone 3D</div>',
      '</div>',
      '<div style="display:grid;grid-template-columns:1fr 1fr;gap:6px;margin-bottom:10px;">',
      '  <button class="btn-xs btn-primary" id="btn-dossier-filter-vault" onclick="filterVaultByCluster(\'' + escHtml(c.cluster_id) + '\', \'' + escHtml(c.short_label) + '\')">Filter di Threat Vault</button>',
      '  <button class="btn-xs btn-subtle-emerald" id="btn-dossier-expand" onclick="expandClusterSeed(\'' + escHtml(c.seed_domain) + '\')">Expand Mirrors</button>',
      '</div>',
      '<div class="insp-label"><span>BUKTI KETERHUBUNGAN SINDIKAT</span></div>',
      proofs.map(function (p) { return '<div class="pass-item" style="color:var(--text);">' + escHtml(p) + '</div>'; }).join(''),
      '<div class="insp-label" style="margin-top:10px;"><span>DAFTAR SITUS TERHUBUNG [' + keys.length + ']</span></div>',
      '<div style="display:flex;flex-direction:column;gap:4px;">',
      keys.slice(0, 18).map(function (k) {
        return (
          '<div class="sig-row" style="align-items:center;">' +
          '  <span class="mono" style="color:var(--ice);cursor:pointer;word-break:break-all;" onclick="flyAndSelectNode3D(\'' + escHtml(k) + '\')">' + escHtml(k) + '</span>' +
          '  <button class="btn-xs" style="padding:2px 6px;font-size:10px;" onclick="openInVaultInspector(\'' + escHtml(k) + '\')">Inspect</button>' +
          '</div>'
        );
      }).join(''),
      '</div>',
    ].join('');
  }

  /* Crisp Smart HTML HUD Callout Overlay (Overlap-Culled, GPU translate3d) */
  function updateSmartHudOverlay() {
    const layer = document.getElementById('graph-3d-labels-layer');
    if (!layer || !camera || !renderer) return;
    const w = renderer.domElement.clientWidth;
    const h = renderer.domElement.clientHeight;
    if (w < 120 || h < 120) return;

    const isMob = window.innerWidth <= 768;
    const topSafe = isMob ? 6 : (isFullscreen3D ? 92 : 52);
    const botSafe = isMob ? 6 : 44;
    const rightSafe = (isFullscreen3D && !isMob) ? 386 : 12;
    const usableRight = Math.max(180, w - rightSafe);

    const candidates = [];
    const projVec = new THREE.Vector3();
    const hasTrace = highlightedNodeIds.size > 0;

    for (const n of graphData.nodes) {
      const rec = nodeRecords.get(n.id);
      if (!rec || !rec.mesh.visible) continue;

      const isSelected = n.id === selectedNodeId;
      const isHovered = n.id === hoveredNodeId;
      const isTraced = hasTrace && highlightedNodeIds.has(n.id);
      const isBackbone = n.tier_level === 0;
      const isTopHub = n.tier_level === 1 && n.degree >= 5;
      const isFocusCluster = !hasTrace && selectedClusterId && n.cluster_id === selectedClusterId;

      if (activeRoute) {
        if (!isTraced && !isHovered) continue;
      } else if (!isSelected && !isHovered && !isTraced && !isBackbone && !isTopHub && !isFocusCluster) {
        continue;
      }

      projVec.set(n.x, n.y, n.z).project(camera);
      if (projVec.z < -1.0 || projVec.z >= 0.9998) continue;

      const sx = (projVec.x * 0.5 + 0.5) * w;
      const sy = (-projVec.y * 0.5 + 0.5) * h;
      if (sx < 16 || sx > usableRight - 10 || sy < topSafe || sy > h - botSafe) continue;

      let priority = 10;
      if (activeRoute && isTraced) {
        if (n.id === activeRoute.fromId) priority = 100;
        else if (n.id === activeRoute.toId) priority = 98;
        else priority = 92 - (highlightedHopMap.get(n.id) || 1);
      } else if (isSelected) priority = 100;
      else if (isHovered) priority = 95;
      else if (isBackbone) priority = hasTrace && !isTraced ? 25 : 80;
      else if (isTraced && n.tier_level === 1) priority = 74;
      else if (isTraced) priority = 62;
      else if (isFocusCluster && n.tier_level === 1) priority = 70;
      else if (isTopHub) priority = 48;

      if (!activeRoute && hasTrace && !isTraced && !isBackbone) continue;

      candidates.push({
        node: n,
        sx: sx,
        sy: sy,
        ndcZ: projVec.z,
        priority: priority,
        isSelected: isSelected,
        isHovered: isHovered,
        isTraced: isTraced,
        isBackbone: isBackbone,
      });
    }

    candidates.sort(function (a, b) {
      return b.priority - a.priority || a.ndcZ - b.ndcZ;
    });

    const placed = [];
    const maxLabels = isMob ? 8 : (hasTrace ? 18 : 14);
    let usedCount = 0;

    for (const c of candidates) {
      if (usedCount >= maxLabels) break;
      const n = c.node;
      let mainTxt = n.short_hud_label || n.label;
      let subBadge = '';
      let pillClass = 'hud-callout-pill';
      const isRouteNode = Boolean(activeRoute && c.isTraced);

      if (isRouteNode) {
        const hopNum = highlightedHopMap.get(n.id);
        if (n.id === activeRoute.fromId) {
          pillClass += ' hud-callout-active';
          subBadge = '[TITIK A]';
        } else if (n.id === activeRoute.toId) {
          pillClass += ' hud-callout-active';
          subBadge = '[TITIK B]';
        } else {
          pillClass += ' hud-callout-traced';
          subBadge = '[HOP ' + hopNum + ']';
        }
      } else if (c.isSelected || (c.isHovered && !selectedNodeId)) {
        pillClass += ' hud-callout-active';
        const connCnt = n.connected_sites_count || n.degree || 0;
        const hopNbs = (adjList.get(n.id) || []).slice(0, 2).map(function (r) {
          const pn = nodeById.get(r.neighborId);
          return pn ? (pn.short_hud_label || pn.label) : r.neighborId;
        });
        const chainStr = hopNbs.length ? (' -> ' + hopNbs.join(' -> ')) : '';
        mainTxt = (n.short_hud_label || n.label) + chainStr;
        subBadge = '[' + connCnt + ' CONNECTED]';
      } else if (c.isTraced) {
        const hopNum = highlightedHopMap.get(n.id);
        pillClass += ' hud-callout-traced';
        subBadge = hopNum === 1 ? '[HOP 1]' : '[HOP ' + hopNum + ' // CONNECTED]';
      } else if (c.isBackbone) {
        pillClass += ' hud-callout-backbone';
      } else {
        pillClass += ' hud-callout-hub';
      }

      const maxPillW = Math.min(315, Math.max(130, usableRight - 20));
      const estW = Math.min(maxPillW, Math.max(88, (mainTxt.length + subBadge.length + 2) * 6.8 + 26));
      const estH = (pillClass.includes('hud-callout-active')) ? 30 : 22;
      let bx = c.isBackbone && !c.isSelected && !isRouteNode ? (c.sx - estW * 0.5) : (c.sx + 14);
      let by = c.isBackbone && !c.isSelected && !isRouteNode ? (c.sy + 14) : (c.sy - estH * 0.5);
      if (bx + estW > usableRight - 8) {
        bx = c.sx - estW - 14;
      }
      bx = Math.max(8, Math.min(usableRight - estW - 8, bx));
      by = Math.max(topSafe, Math.min(h - botSafe - estH, by));

      const hasCollision = function (tx, ty) {
        return placed.some(function (r) {
          return tx < r.x + r.w + 6 && tx + estW + 6 > r.x && ty < r.y + r.h + 4 && ty + estH + 4 > r.y;
        });
      };

      if (hasCollision(bx, by)) {
        if (isRouteNode || c.isSelected || c.isHovered) {
          const nudges = [-28, 28, -56, 56, -84, 84];
          for (const dy of nudges) {
            const tryY = Math.max(topSafe, Math.min(h - botSafe - estH, by + dy));
            if (!hasCollision(bx, tryY)) {
              by = tryY;
              break;
            }
          }
        } else {
          continue;
        }
      }
      placed.push({ x: bx, y: by, w: estW, h: estH });

      let el = hudLabelsPool[usedCount];
      if (!el) {
        el = document.createElement('div');
        layer.appendChild(el);
        hudLabelsPool.push(el);
      }
      if (el._hudClass !== pillClass) {
        el.className = pillClass;
        el._hudClass = pillClass;
      }
      if (el._hudVisible !== true) {
        el.style.display = 'block';
        el._hudVisible = true;
      }
      if (
        el._hudX === undefined ||
        Math.abs(bx - el._hudX) >= 0.5 ||
        Math.abs(by - el._hudY) >= 0.5
      ) {
        el.style.transform = 'translate3d(' + Math.round(bx) + 'px,' + Math.round(by) + 'px,0)';
        el._hudX = bx;
        el._hudY = by;
      }
      const contentKey = mainTxt + '\u0000' + subBadge;
      if (el._hudKey !== contentKey) {
        el.innerHTML =
          '<span class="hud-lbl-txt">' + escHtml(mainTxt) + '</span>' +
          (subBadge ? ' <span class="hud-lbl-tag">' + escHtml(subBadge) + '</span>' : '');
        el._hudKey = contentKey;
      }
      usedCount++;
    }

    for (let i = usedCount; i < hudLabelsPool.length; i++) {
      const unusedEl = hudLabelsPool[i];
      if (unusedEl._hudVisible !== false) {
        unusedEl.style.display = 'none';
        unusedEl._hudVisible = false;
      }
    }
  }

  /* Bind Game-Style Controls: WASD Free-Fly + Mouse Orbit/Pan/Zoom + Click-to-Fly + Fullscreen */
  function bindViewportEvents(canvas) {
    if (canvas.dataset.threeBound === '1') return;
    canvas.dataset.threeBound = '1';

    canvas.addEventListener('contextmenu', function (e) { e.preventDefault(); });

    canvas.addEventListener('pointerdown', function (e) {
      isPointerDragging = true;
      pointerButton = e.button;
      pointerMoved = false;
      pointerDownX = e.clientX;
      pointerDownY = e.clientY;
      lastPointerX = e.clientX;
      lastPointerY = e.clientY;
      activeTween = null;
    });

    const onPointerUp = function () {
      isPointerDragging = false;
    };

    const onPointerMove = function (e) {
      if (!renderer || !camera) return;
      if (typeof currentView !== 'undefined' && currentView !== 'clusters') return;
      const rect = canvas.getBoundingClientRect();

      if (isPointerDragging) {
        const dx = e.clientX - lastPointerX;
        const dy = e.clientY - lastPointerY;
        lastPointerX = e.clientX;
        lastPointerY = e.clientY;
        if (Math.hypot(e.clientX - pointerDownX, e.clientY - pointerDownY) > 4) {
          pointerMoved = true;
        }

        if (pointerButton === 0 && !e.shiftKey) {
          // Left-Click Drag -> Smooth 3D Orbit around orbitPivot
          const newYaw = window.camYaw - dx * 0.0062;
          const newPitch = Math.max(-1.32, Math.min(1.32, window.camPitch + dy * 0.0054));
          placeCameraOrbitingPivot(orbitPivot, newYaw, newPitch, orbitDist);
        } else {
          // Right-Click Drag (or Shift+Drag) -> 3D Strafe / Pan camera & target together
          const forward = new THREE.Vector3();
          camera.getWorldDirection(forward);
          const right = new THREE.Vector3().crossVectors(forward, new THREE.Vector3(0, 1, 0)).normalize();
          const up = new THREE.Vector3().crossVectors(right, forward).normalize();
          const panScale = Math.max(0.18, orbitDist * 0.0014);
          const deltaVec = right.multiplyScalar(-dx * panScale).add(up.multiplyScalar(dy * panScale));
          cameraPos.add(deltaVec);
          orbitPivot.add(deltaVec);
          camera.position.copy(cameraPos);
          camera.lookAt(orbitPivot);
          syncCameraOrientationFromAngles();
        }
        return;
      }

      // Hover Raycast (throttled ~30fps)
      const now = performance.now();
      if (now - lastRaycastTs < 30) return;
      lastRaycastTs = now;

      const mx = e.clientX - rect.left;
      const my = e.clientY - rect.top;
      if (mx < 0 || my < 0 || mx > rect.width || my > rect.height) {
        hoveredNodeId = '';
        canvas.style.cursor = 'grab';
        return;
      }
      const ndc = new THREE.Vector2((mx / rect.width) * 2 - 1, -(my / rect.height) * 2 + 1);
      raycaster.setFromCamera(ndc, camera);
      const hits = raycaster.intersectObjects(pickableMeshes, false);
      const validHit = hits.find(function (h) { return h.object.visible; });
      if (validHit) {
        hoveredNodeId = validHit.object.userData.nodeId || '';
        canvas.style.cursor = 'pointer';
      } else {
        hoveredNodeId = '';
        canvas.style.cursor = 'grab';
      }
    };

    window.addEventListener('pointerup', onPointerUp);
    window.addEventListener('pointermove', onPointerMove);

    canvas.addEventListener('wheel', function (e) {
      e.preventDefault();
      activeTween = null;
      const factor = e.deltaY > 0 ? 1.12 : 0.88;
      placeCameraOrbitingPivot(orbitPivot, window.camYaw, window.camPitch, orbitDist * factor);
    }, { passive: false });

    canvas.addEventListener('click', function (e) {
      if (pointerMoved) return;
      const rect = canvas.getBoundingClientRect();
      const ndc = new THREE.Vector2(
        ((e.clientX - rect.left) / rect.width) * 2 - 1,
        -((e.clientY - rect.top) / rect.height) * 2 + 1
      );
      raycaster.setFromCamera(ndc, camera);
      const hits = raycaster.intersectObjects(pickableMeshes, false);
      const validHit = hits.find(function (h) { return h.object.visible; });
      if (validHit && validHit.object.userData.nodeId) {
        selectNodeAndTrace(validHit.object.userData.nodeId, true, false);
      }
    });

    canvas.addEventListener('dblclick', function (e) {
      const rect = canvas.getBoundingClientRect();
      const ndc = new THREE.Vector2(
        ((e.clientX - rect.left) / rect.width) * 2 - 1,
        -((e.clientY - rect.top) / rect.height) * 2 + 1
      );
      raycaster.setFromCamera(ndc, camera);
      const hits = raycaster.intersectObjects(pickableMeshes, false);
      const validHit = hits.find(function (h) { return h.object.visible; });
      if (validHit && validHit.object.userData.nodeId) {
        selectNodeAndTrace(validHit.object.userData.nodeId, true, true);
      }
    });

    // WASD + Space/E + C/Q + Shift Turbo + F Fullscreen Keyboard Controls
    const onKeyDown = function (e) {
      const tag = (document.activeElement?.tagName || '').toUpperCase();
      if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || document.activeElement?.isContentEditable) {
        return;
      }
      if (typeof currentView !== 'undefined' && currentView !== 'clusters') return;

      if (e.code === 'KeyF' && !e.ctrlKey && !e.metaKey && !e.altKey) {
        e.preventDefault();
        toggleGraphFullscreen();
        return;
      }
      if (e.code === 'Escape' && isFullscreen3D) {
        e.preventDefault();
        toggleGraphFullscreen(false);
        return;
      }

      const flightCodes = [
        'KeyW', 'KeyA', 'KeyS', 'KeyD', 'KeyE', 'KeyQ', 'KeyC',
        'Space', 'ShiftLeft', 'ShiftRight', 'ArrowUp', 'ArrowDown', 'ArrowLeft', 'ArrowRight',
      ];
      if (flightCodes.includes(e.code)) {
        if (e.code === 'Space' || e.code.startsWith('Arrow')) e.preventDefault();
        activeTween = null;
        keysDown.add(e.code);
      }
    };

    const onKeyUp = function (e) {
      keysDown.delete(e.code);
    };

    const onWindowBlur = function () {
      keysDown.clear();
    };

    const onVisibilityChange = function () {
      if (!document.hidden) resumeGraphLoop();
    };

    window.addEventListener('keydown', onKeyDown);
    window.addEventListener('keyup', onKeyUp);
    window.addEventListener('blur', onWindowBlur);
    document.addEventListener('visibilitychange', onVisibilityChange);

    boundWindowHandlers = {
      onPointerUp: onPointerUp,
      onPointerMove: onPointerMove,
      onKeyDown: onKeyDown,
      onKeyUp: onKeyUp,
      onWindowBlur: onWindowBlur,
      onVisibilityChange: onVisibilityChange,
    };
  }

  /* Main 60 FPS Game Render Loop (auto-pauses when Clusters tab or document is hidden) */
  function animateThreeLoop() {
    if (!renderer || !scene || !camera || document.hidden || (typeof currentView !== 'undefined' && currentView !== 'clusters')) {
      rafId = null;
      loopRunning = false;
      return;
    }
    rafId = requestAnimationFrame(animateThreeLoop);

    const dt = Math.min(0.05, clock.getDelta());
    const now = performance.now();

    // 0. Fade/scale newly discovered nodes onto the stage (realtime live growth)
    updateLiveGrowthAnimation(now);

    // 1. Cinematic Camera Glide Tween
    if (activeTween) {
      const u = Math.min(1.0, (now - activeTween.t0) / activeTween.dur);
      const ease = 1.0 - Math.pow(1.0 - u, 3);
      cameraPos.lerpVectors(activeTween.startPos, activeTween.endPos, ease);
      orbitPivot.lerpVectors(activeTween.startPivot, activeTween.endPivot, ease);
      window.camYaw = activeTween.startYaw + (activeTween.endYaw - activeTween.startYaw) * ease;
      window.camPitch = activeTween.startPitch + (activeTween.endPitch - activeTween.startPitch) * ease;
      orbitDist = activeTween.startDist + (activeTween.endDist - activeTween.startDist) * ease;
      camera.position.copy(cameraPos);
      camera.lookAt(orbitPivot);
      syncCameraOrientationFromAngles();
      if (u >= 1.0) activeTween = null;
    } else {
      // 2. Auto-Rotate when enabled
      if (graphAutoRotate && !isPointerDragging && keysDown.size === 0) {
        placeCameraOrbitingPivot(orbitPivot, window.camYaw + dt * 0.22, window.camPitch, orbitDist);
      }

      // 3. WASD / Arrow / Space / C Free-Fly Velocity Physics
      const moveFwd = (keysDown.has('KeyW') || keysDown.has('ArrowUp') ? 1 : 0) - (keysDown.has('KeyS') || keysDown.has('ArrowDown') ? 1 : 0);
      const moveStrafe = (keysDown.has('KeyD') || keysDown.has('ArrowRight') ? 1 : 0) - (keysDown.has('KeyA') || keysDown.has('ArrowLeft') ? 1 : 0);
      const moveVert = (keysDown.has('Space') || keysDown.has('KeyE') ? 1 : 0) - (keysDown.has('KeyC') || keysDown.has('KeyQ') ? 1 : 0);

      if (moveFwd !== 0 || moveStrafe !== 0 || moveVert !== 0) {
        const turbo = (keysDown.has('ShiftLeft') || keysDown.has('ShiftRight')) ? 2.5 : 1.0;
        const accel = 580.0 * turbo;
        const forward = new THREE.Vector3();
        camera.getWorldDirection(forward);
        const right = new THREE.Vector3().crossVectors(forward, new THREE.Vector3(0, 1, 0)).normalize();
        const accelVec = new THREE.Vector3()
          .addScaledVector(forward, moveFwd)
          .addScaledVector(right, moveStrafe)
          .addScaledVector(new THREE.Vector3(0, 1, 0), moveVert);
        if (accelVec.lengthSq() > 0.001) {
          accelVec.normalize().multiplyScalar(accel * dt);
          flyVelocity.add(accelVec);
        }
      }

      if (flyVelocity.lengthSq() > 0.02) {
        const stepDelta = flyVelocity.clone().multiplyScalar(dt);
        cameraPos.add(stepDelta);
        cameraPos.y = Math.max(HORIZON_GRID_Y + 12.0, Math.min(520.0, cameraPos.y));
        orbitPivot.add(stepDelta);
        camera.position.copy(cameraPos);
        camera.lookAt(orbitPivot);
        flyVelocity.multiplyScalar(Math.exp(-7.5 * dt));
        syncCameraOrientationFromAngles();
      }
    }

    // 4. Stream Directional Data Pulses Along Curved 3D Bezier Pathways
    if (pulsesPoints && pulseItems.length > 0) {
      const ptTmp = new THREE.Vector3();
      const hasTrace = highlightedNodeIds.size > 0;
      const posAttr = pulsesPoints.geometry.getAttribute('position');
      for (let i = 0; i < pulseItems.length; i++) {
        const pi = pulseItems[i];
        const lr = linkRecords[pi.recIdx];
        if (!lr) continue;
        const speedBoost = hasTrace && highlightedLinkIndices.has(pi.recIdx) ? 2.65 : 1.0;
        pi.t = (pi.t + dt * pi.speed * speedBoost) % 1.0;
        lr.curve.getPoint(pi.t, ptTmp);
        pulsePosArray[i * 3] = ptTmp.x;
        pulsePosArray[i * 3 + 1] = ptTmp.y;
        pulsePosArray[i * 3 + 2] = ptTmp.z;
      }
      posAttr.needsUpdate = true;
    }

    // 5. Update 3D Rotating Tactical Targeting Reticle
    const reticleTargetId = hoveredNodeId || selectedNodeId;
    const reticleRec = reticleTargetId ? nodeRecords.get(reticleTargetId) : null;
    if (reticleRec && reticleRec.mesh.visible) {
      reticleGroup.visible = true;
      reticleGroup.position.copy(reticleRec.mesh.position);
      reticleGroup.quaternion.copy(camera.quaternion);
      const pulseScale = reticleRec.baseRadius * (1.55 + Math.sin(now * 0.005) * 0.08);
      reticleGroup.scale.setScalar(pulseScale);
      reticleOuterRing.rotation.z += dt * 0.95;
      reticleInnerRing.rotation.z -= dt * 1.45;
    } else {
      reticleGroup.visible = false;
    }

    renderer.render(scene, camera);
    updateSmartHudOverlay();
  }

  /* ================= PUBLIC GLOBAL FUNCTIONS FOR WORKBENCH UI ================= */

  window.resumeGraphLoop = resumeGraphLoop;
  window.disposeThreeEngine = disposeThreeEngine;

  /* Realtime entry point used by /ws/live frames: append new discoveries to the
   * live 3D scene without a full rebuild. Safe to call before the renderer is up
   * (the data lands in graphData and appears when the clusters view opens). */
  window.applyLiveGraphNodes = function applyLiveGraphNodes(newNodes) {
    var added = appendLiveNodes(newNodes);
    if (added > 0) {
      populateRouteDatalist();
      window.__GRAPH_3D_STATE__.liveNodes = (window.__GRAPH_3D_STATE__.liveNodes || 0) + added;
    }
    return added;
  };

  window.getLiveGraphState = function getLiveGraphState() {
    return {
      nodeCount: graphData.nodes.length,
      liveNodeCount: graphData.nodes.filter(function (n) { return n.__live; }).length,
      growing: liveGrowth.length,
      applied: window.__LIVE_GRAPH_STATE__.applied,
      duplicate: window.__LIVE_GRAPH_STATE__.duplicate,
      failed: window.__LIVE_GRAPH_STATE__.failed,
    };
  };

  window.loadNetworkGraph = async function loadNetworkGraph() {
    const showSingletons = document.getElementById('chk-graph-singletons')?.checked ? 'true' : 'false';
    const res = await fetch('/api/graph?limit=360&include_singletons=' + showSingletons);
    if (!res.ok) {
      if (typeof showToast === 'function') {
        showToast('3D GRAPH LOAD FAILED', 'Gagal memuat data graf 3D (HTTP ' + res.status + ').', 'err');
      }
      return;
    }
    const data = await res.json();

    graphData = {
      nodes: data.nodes || [],
      links: data.links || [],
      clusters: data.clusters || [],
      featured_routes: data.featured_routes || [],
      summary: data.summary || {},
    };

    nodeById = new Map(graphData.nodes.map(function (n) { return [n.id, n]; }));
    adjList = new Map(graphData.nodes.map(function (n) { return [n.id, []]; }));

    const validLinks = [];
    for (let i = 0; i < graphData.links.length; i++) {
      const l = graphData.links[i];
      if (!nodeById.has(l.source) || !nodeById.has(l.target)) continue;
      const idx = validLinks.length;
      validLinks.push(l);
      adjList.get(l.source).push({ neighborId: l.target, linkIdx: idx, link: l });
      adjList.get(l.target).push({ neighborId: l.source, linkIdx: idx, link: l });
    }
    graphData.links = validLinks;

    const pillEl = document.getElementById('graph-stats-pill');
    if (pillEl) {
      pillEl.textContent =
        (graphData.summary.backbone_count || 0) + ' BACKBONES // ' +
        (graphData.clusters.length || 0) + ' SYNDICATES // ' +
        graphData.nodes.length + ' NODES // ' +
        graphData.links.length + ' PATHWAYS';
    }

    buildUnified3DScene();
    renderSyndicateIslandsRail();
    resizeThreeViewport();
    resumeGraphLoop();

    if (selectedNodeId && nodeById.has(selectedNodeId)) {
      selectNodeAndTrace(selectedNodeId, false, false);
    } else if (selectedClusterId) {
      focusSyndicateIsland(selectedClusterId, false);
    } else {
      fitAllClusters();
      if (graphData.clusters.length) {
        renderSyndicateDossier3D(graphData.clusters[0], true);
      }
    }
  };

  window.renderSyndicateIslandsRail = function renderSyndicateIslandsRail() {
    const rail = document.getElementById('syndicate-islands-rail');
    if (!rail) return;
    const clusters = graphData.clusters || [];
    const allActive = !selectedClusterId && !selectedNodeId && !activeRoute;
    const allBtn =
      '<button class="island-pill ' + (allActive ? 'active' : '') + '" data-cluster-pill="ALL" onclick="selectAllSyndicateIslands()">' +
      '<span class="island-dot" style="background:var(--accent);"></span>' +
      '<span>Unified 3D Network (' + graphData.nodes.length + ' Node)</span>' +
      '</button>';
    const pills = clusters.map(function (c) {
      const act = selectedClusterId === c.cluster_id;
      return (
        '<button class="island-pill ' + (act ? 'active' : '') + '" data-cluster-pill="' + escHtml(c.cluster_id) + '" onclick="focusSyndicateIsland(\'' + escHtml(c.cluster_id) + '\', true)">' +
        '<span class="island-dot" style="background:' + escHtml(c.color) + ';"></span>' +
        '<span>' + escHtml(c.short_label) + ' [' + c.target_count + ']</span>' +
        '</button>'
      );
    }).join('');
    rail.innerHTML = allBtn + pills;
  };

  window.selectAllSyndicateIslands = function selectAllSyndicateIslands() {
    selectedClusterId = '';
    selectedNodeId = '';
    activeRoute = null;
    highlightedNodeIds.clear();
    highlightedHopMap.clear();
    highlightedLinkIndices.clear();
    if (selectedPointLight) selectedPointLight.intensity = 0.0;
    renderSyndicateIslandsRail();
    applyHighlightStateToScene();
    fitAllClusters();
    if (graphData.clusters.length) renderSyndicateDossier3D(graphData.clusters[0], true);
  };

  window.clearGraphTrace = function clearGraphTrace() {
    window.selectAllSyndicateIslands();
  };

  window.focusSyndicateIsland = function focusSyndicateIsland(cid, updateZoom) {
    const c = (graphData.clusters || []).find(function (x) { return x.cluster_id === cid; });
    if (!c) return;
    selectedClusterId = cid;
    selectedNodeId = '';
    activeRoute = null;
    highlightedNodeIds.clear();
    highlightedHopMap.clear();
    highlightedLinkIndices.clear();

    // Illuminate this syndicate's hubs, sites, AND the macro Backbone(s) they connect to!
    const cNodeIds = graphData.nodes
      .filter(function (n) { return n.cluster_id === cid; })
      .map(function (n) { return n.id; });
    for (const nid of cNodeIds) {
      highlightedNodeIds.add(nid);
      highlightedHopMap.set(nid, 1);
      for (const er of (adjList.get(nid) || [])) {
        highlightedLinkIndices.add(er.linkIdx);
        highlightedNodeIds.add(er.neighborId);
        if (!highlightedHopMap.has(er.neighborId)) highlightedHopMap.set(er.neighborId, 2);
      }
    }

    renderSyndicateIslandsRail();
    applyHighlightStateToScene();
    renderSyndicateDossier3D(c, false);

    if (updateZoom !== false) {
      flyCameraToNodeSet(cNodeIds, 110.0, 650);
    }
  };

  window.fitAllClusters = function fitAllClusters() {
    if (!camera || !cameraPos || !orbitPivot) return;
    startCameraGlide(new THREE.Vector3(0, 8, 12), DEFAULT_ORBIT_DIST, DEFAULT_YAW, DEFAULT_PITCH, 550);
  };

  window.resetGraphCamera = function resetGraphCamera() {
    activeTween = null;
    flyVelocity.set(0, 0, 0);
    placeCameraOrbitingPivot(new THREE.Vector3(0, 8, 12), DEFAULT_YAW, DEFAULT_PITCH, DEFAULT_ORBIT_DIST);
  };

  window.flyToConnectedPath = function flyToConnectedPath() {
    if (highlightedNodeIds.size > 0) {
      flyCameraToNodeSet(highlightedNodeIds, 105.0, 650);
    } else {
      window.fitAllClusters();
    }
  };

  window.flyAndSelectNode3D = function flyAndSelectNode3D(nodeId) {
    selectNodeAndTrace(nodeId, true, false);
  };

  window.setGraphHopDepth = function setGraphHopDepth(depth) {
    hopDepth = Number(depth) || 2;
    document.querySelectorAll('[data-hop-btn]').forEach(function (btn) {
      btn.classList.toggle('active', Number(btn.dataset.hopBtn) === hopDepth);
    });
    if (selectedNodeId && nodeById.has(selectedNodeId)) {
      selectNodeAndTrace(selectedNodeId, false, false);
    }
  };

  window.setRouteEndpoint = function setRouteEndpoint(which, nodeId) {
    const el = document.getElementById(which === 'A' ? 'route-input-a' : 'route-input-b');
    if (el) el.value = nodeId;
    const other = document.getElementById(which === 'A' ? 'route-input-b' : 'route-input-a');
    if (el && other && el.value.trim() && other.value.trim()) {
      traceShortestRoute(
        document.getElementById('route-input-a').value,
        document.getElementById('route-input-b').value
      );
    }
  };

  window.executeRouteTraceUI = function executeRouteTraceUI() {
    const a = document.getElementById('route-input-a')?.value || '';
    const b = document.getElementById('route-input-b')?.value || '';
    traceShortestRoute(a, b);
  };

  window.runDemoCrossSyndicateRoute = function runDemoCrossSyndicateRoute() {
    const routes = graphData.featured_routes || [];
    if (routes.length > 0) {
      const pick = routes[demoRouteCursor % routes.length];
      demoRouteCursor++;
      traceShortestRoute(pick.from, pick.to);
      return;
    }
    const sites = graphData.nodes.filter(function (n) { return n.tier_level === 2; });
    if (sites.length >= 2) {
      traceShortestRoute(sites[0].id, sites[Math.min(sites.length - 1, 8)].id);
    }
  };

  window.toggleGraphAutoRotate = function toggleGraphAutoRotate() {
    graphAutoRotate = !graphAutoRotate;
    const btn = document.getElementById('btn-graph-rot');
    if (btn) btn.textContent = 'Auto-Orbit: ' + (graphAutoRotate ? 'ON' : 'OFF');
  };

  window.setGraphNodeFilter = function setGraphNodeFilter(val) {
    graphTypeFilter = val || 'ALL';
    applyHighlightStateToScene();
  };

  window.toggleGraphFullscreen = function toggleGraphFullscreen(forceState) {
    const shell = document.getElementById('clusters-3d-shell');
    const routeBar = document.getElementById('route-explorer-bar');
    if (!shell) return;
    isFullscreen3D = typeof forceState === 'boolean' ? forceState : !isFullscreen3D;
    shell.classList.toggle('fullscreen-3d', isFullscreen3D);
    if (routeBar) routeBar.classList.toggle('fullscreen-route-hud', isFullscreen3D);
    window.__GRAPH_3D_STATE__.fullscreen = isFullscreen3D;
    const btn = document.getElementById('btn-graph-fullscreen');
    if (btn) btn.textContent = isFullscreen3D ? 'Exit Fullscreen [Esc]' : 'Fullscreen 3D [F]';
    setTimeout(resizeThreeViewport, 30);
    requestAnimationFrame(resizeThreeViewport);
    resumeGraphLoop();
  };

  window.applyKeyFlightStepForTest = function applyKeyFlightStepForTest(keyCode, durationSec) {
    if (!camera || !cameraPos || !orbitPivot) return null;
    activeTween = null;
    const forward = new THREE.Vector3();
    camera.getWorldDirection(forward);
    const right = new THREE.Vector3().crossVectors(forward, new THREE.Vector3(0, 1, 0)).normalize();
    const step = (durationSec || 0.35) * 145.0;
    if (keyCode === 'KeyW') { cameraPos.addScaledVector(forward, step); orbitPivot.addScaledVector(forward, step); }
    else if (keyCode === 'KeyS') { cameraPos.addScaledVector(forward, -step); orbitPivot.addScaledVector(forward, -step); }
    else if (keyCode === 'KeyD') { cameraPos.addScaledVector(right, step); orbitPivot.addScaledVector(right, step); }
    else if (keyCode === 'KeyA') { cameraPos.addScaledVector(right, -step); orbitPivot.addScaledVector(right, -step); }
    camera.position.copy(cameraPos);
    camera.lookAt(orbitPivot);
    syncCameraOrientationFromAngles();
    return window.__GRAPH_3D_STATE__.cameraPosition;
  };
})();
